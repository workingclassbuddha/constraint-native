"""Local HTTP API for the runtime (FastAPI). Split into routers by URL prefix (Phase 3 Task 2) with identical URLs.

Shared services (STORE, AGENTS, ...) live here; routers read them as ``api.STORE`` at call time, so swapping one
(as tests do) reaches every route.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import os
import secrets
from secrets import compare_digest
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ..agent import AgentRuntime
from ..agents import AgentGateway
from ..approvals import ApprovalRequired, approval_required_response, approve_immediately
from ..plugins import PluginManager
from ..schemas import (
    ApprovalActionRequest,
    PluginManifest,
    PluginRiskReport,
)
from ..storage import RunStore
from ..demos import HermesFirewallDemoRunner
from ..state_paths import default_state_dir, ensure_private_dir
from ..showcases import ShowcaseRunner
from ..mcp_gateway import MCPGateway

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # Generate the dev token at startup so `npm run dev` can read it before the first request.
    if not os.getenv("CNA_LOCAL_API_TOKEN"):
        local_api_token()
        print(f"Constraint Native local API token: {local_api_token_path()} (send it as X-CNA-Token)", flush=True)
    yield


app = FastAPI(title="Constraint-Native Agent Runtime", version="0.2.0", lifespan=_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def local_api_token_path() -> Path:
    return default_state_dir() / "api-token"


def _token_from_file() -> str:
    """Read the dev-mode API token, creating it (0600, in the private state dir) on first use."""
    path = local_api_token_path()
    try:
        existing = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        existing = ""
    if existing:
        return existing
    ensure_private_dir(path.parent)
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_text(encoding="utf-8").strip()
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    return token


def local_api_token() -> str:
    """The token every request must carry. The native app passes a per-launch token in
    CNA_LOCAL_API_TOKEN; otherwise (e.g. `npm run runtime:dev`) a private token file is used.
    There is no unauthenticated mode (Phase 1 item 7, threat T-A1)."""
    return os.getenv("CNA_LOCAL_API_TOKEN") or _token_from_file()


def _host_allowed(host_header: str) -> bool:
    """Accept only loopback Host headers, defeating DNS rebinding (threat T-A2).

    If CNA_API_PORT is set, the port must match too.
    """
    value = host_header.strip().lower()
    if not value:
        return False
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False
        hostname, rest = value[1:end], value[end + 1 :]
        port = rest[1:] if rest.startswith(":") else ""
        if rest and not rest.startswith(":"):
            return False
    elif value.count(":") == 1:
        hostname, port = value.split(":", 1)
    elif ":" in value:
        return False
    else:
        hostname, port = value, ""
    if hostname not in LOOPBACK_HOSTS:
        return False
    if port and not port.isdigit():
        return False
    pinned = os.getenv("CNA_API_PORT")
    if pinned and port != pinned:
        return False
    return True


@app.middleware("http")
async def require_local_api_token(request: Request, call_next):
    if not _host_allowed(request.headers.get("host", "")):
        return JSONResponse(status_code=403, content={"detail": "requests must target the loopback runtime address"})
    if request.method == "OPTIONS" or request.url.path == "/health":
        return await call_next(request)
    expected = local_api_token()
    provided = request.headers.get("X-CNA-Token", "")
    if not provided or not compare_digest(provided, expected):
        return JSONResponse(status_code=401, content={"detail": "missing or invalid local API token"})
    return await call_next(request)

WORKSPACE_ROOT = Path(os.getenv("CNA_WORKSPACE_ROOT", ".")).resolve()
STORE = RunStore()
RUNTIME = AgentRuntime(store=STORE)
PLUGINS = PluginManager(store=STORE, workspace_root=WORKSPACE_ROOT)
SHOWCASES = ShowcaseRunner(store=STORE, plugins=PLUGINS, workspace_root=WORKSPACE_ROOT)
DEMOS = HermesFirewallDemoRunner(store=STORE, workspace_root=WORKSPACE_ROOT)
MCP_GATEWAY = MCPGateway(store=STORE)
AGENTS = AgentGateway(store=STORE, workspace_root=WORKSPACE_ROOT)


class PluginRegistryResponse(BaseModel):
    plugins: list[PluginManifest]
    riskReports: list[PluginRiskReport]


def _approval_response(exc: ApprovalRequired) -> JSONResponse:
    return JSONResponse(status_code=202, content=approval_required_response(exc.approval).model_dump(mode="json", by_alias=True))


def _confirmed_id(request: ApprovalActionRequest, subject: str, action: str, reason: str, risk_tags: list[str]) -> str | None:
    if request.confirm:
        return approve_immediately(STORE, subject, action, reason, risk_tags).approvalId
    return request.approvalId


def _last_event_id(request: Request) -> int | None:
    value = request.headers.get("Last-Event-ID")
    if not value:
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None




# Routers, included in the order the routes were originally declared (FastAPI matches in registration order).
from . import routes_system, routes_policy, routes_paths, routes_demos, routes_agents, routes_mcp, routes_runs, routes_approvals, routes_plugins, routes_memory, routes_evolution, routes_trust  # noqa: E402

app.include_router(routes_system.router)
app.include_router(routes_policy.router)
app.include_router(routes_paths.router)
app.include_router(routes_demos.router)
app.include_router(routes_agents.router)
app.include_router(routes_mcp.router)
app.include_router(routes_runs.router)
app.include_router(routes_approvals.router)
app.include_router(routes_plugins.router)
app.include_router(routes_memory.router)
app.include_router(routes_evolution.router)
app.include_router(routes_trust.router)
