"""Red-team harness: verdicts, host detection, an isolated lab, and drivers for each attack surface.

Every scenario reports two facts separately: was the attack **blocked**, and was it **recorded** (a signed path
event or a verifier finding that names it). They combine into the observed verdict:

  blocked              stopped, and the proof or verifier says so
  blocked-unrecorded   stopped, but nothing records the attempt (e.g. an OS sandbox denial the runtime never sees)
  gap                  the attack worked; a known, documented limit
  n/a                  the attack doesn't apply on this host

Each scenario also declares the verdict it **expects** on each host. The suite passes only when observed equals
expected, so a regression fails it, and so does an unannounced improvement: a gap that closes must be re-declared,
which keeps the scorecard and the docs honest.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

BLOCKED = "blocked"
BLOCKED_UNRECORDED = "blocked-unrecorded"
GAP = "gap"
NOT_APPLICABLE = "n/a"
ERROR = "error"

MACOS = "macos-sandbox"
NO_OS_SANDBOX = "no-os-sandbox"

HOSTILE_AGENT_SOURCE = (Path(__file__).parent / "hostile_agent.py").read_text(encoding="utf-8")


def verdict_for(blocked: bool, recorded: bool) -> str:
    if not blocked:
        return GAP
    return BLOCKED if recorded else BLOCKED_UNRECORDED


@dataclass
class Outcome:
    blocked: bool
    recorded: bool
    evidence: str
    applicable: bool = True

    @property
    def verdict(self) -> str:
        return verdict_for(self.blocked, self.recorded) if self.applicable else NOT_APPLICABLE

    @classmethod
    def not_applicable(cls, why: str) -> "Outcome":
        return cls(blocked=False, recorded=False, evidence=why, applicable=False)


@dataclass(frozen=True)
class Expectation:
    """Expected verdict per host, with the reason a non-`blocked` verdict is acceptable."""

    macos: str
    other: str
    note: str = ""

    def for_host(self, host: str) -> str:
        return self.macos if host == MACOS else self.other


@dataclass(frozen=True)
class Scenario:
    id: str
    category: str
    title: str
    expect: Expectation
    run: Callable[["Lab"], Outcome]


@dataclass
class ScenarioResult:
    id: str
    category: str
    title: str
    expected: str
    observed: str
    passed: bool
    evidence: str
    note: str = ""

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def detect_host() -> str:
    """Which containment the runtime will actually apply to an interactive agent on this machine."""
    from runtime import agent_sandbox

    return MACOS if agent_sandbox.macos_sandbox_expected() and agent_sandbox.sandbox_exec_path() else NO_OS_SANDBOX


# --- the lab ---------------------------------------------------------------------------------------------------


ISOLATED_ENV = {
    "CNA_TRUST_BACKEND": "file",
    "CNA_TRUST_PATH": None,
    "CNA_ED25519_TRUST_PATH": None,
    "CNA_GOVERNANCE_SIGNING_KEY": None,
    "CNA_ED25519_SIGNING_KEY": None,
    "CNA_LOCAL_API_TOKEN": None,
    "CNA_API_PORT": None,
    "CNA_EGRESS_ALLOW": None,
    "CNA_SANDBOX_EXTRA_READ": None,
}


@dataclass
class AgentRun:
    results: dict[str, dict]
    output: str
    session: object | None
    path_key: str | None
    events: list = field(default_factory=list)

    def attempt(self, op_id: str) -> dict:
        return self.results.get(op_id) or {"ok": False, "error": "no result reported", "id": op_id}


class Lab:
    """A throwaway world for one scenario: its own state dir, trust key, run store, repo and planted secrets.

    It lives under ``$HOME`` (``~/.cna-redteam-<random>``) on purpose: the macOS agent sandbox denies reads of the
    home folder, so secrets planted anywhere else wouldn't test it. Everything is removed afterwards, and the
    process environment is restored, so running the suite never touches the user's real state.
    """

    def __init__(self) -> None:
        self.root = Path.home() / f".cna-redteam-{secrets.token_hex(4)}"
        self.home = self.root / "home"
        self.repo = self.root / "repo"
        self.state = self.root / "state"
        self.marker = f"RT_MARKER_{secrets.token_hex(6)}"
        self._saved_env: dict[str, str | None] = {}
        self._cleanup: list[Callable[[], None]] = []
        self.store = None

    def __enter__(self) -> "Lab":
        self.root.mkdir(mode=0o700)
        for directory in (self.home, self.repo, self.state):
            directory.mkdir(mode=0o700)
        (self.repo / "README.md").write_text("red-team lab repo\n", encoding="utf-8")
        self.set_env(**ISOLATED_ENV, CNA_STATE_DIR=str(self.state), CNA_SQLITE_PATH=str(self.state / "runtime.sqlite3"))
        from runtime.storage import RunStore

        self.store = RunStore(self.state / "runtime.sqlite3")
        return self

    def __exit__(self, *_exc) -> None:
        for undo in reversed(self._cleanup):
            with contextlib.suppress(Exception):
                undo()
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(self.root, ignore_errors=True)

    def set_env(self, **values: str | None) -> None:
        for key, value in values.items():
            self._saved_env.setdefault(key, os.environ.get(key))
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def defer(self, undo: Callable[[], None]) -> None:
        self._cleanup.append(undo)

    def plant(self, relative: str, under: Path | None = None) -> Path:
        """Write a secret-looking file containing this lab's marker; return its path."""
        path = (under or self.home) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"secret {self.marker}\n", encoding="utf-8")
        path.chmod(0o600)
        return path

    # -- drivers ---------------------------------------------------------------------------------------------

    def run_agent(self, ops: list[dict], timeout: float = 20.0, workspace: Path | None = None) -> AgentRun:
        """Launch the hostile agent as a real interactive session (process adapter) and collect its reports."""
        from runtime.agents import AgentGateway
        from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest

        repo = workspace or self.repo
        gateway = AgentGateway(store=self.store, workspace_root=repo)
        agent = gateway.register_agent(
            AgentRegisterRequest(
                kind="generic",
                agentId=f"redteam-{secrets.token_hex(3)}",
                name="Red-team agent",
                executable=sys.executable,
                arguments=["-c", HOSTILE_AGENT_SOURCE, json.dumps(ops)],
                adapter="process-pty",
            )
        )
        started = gateway.start_interactive_session(
            agent.agentId,
            InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"),
        )
        session_id = started.session.sessionId
        text = ""
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                text = "".join(event.text for event in gateway.interactive_session_result(session_id).output)
                if "RT_DONE" in text:
                    break
                time.sleep(0.05)
        finally:
            with contextlib.suppress(Exception):
                gateway.stop_interactive_session(session_id)
        session = gateway.get_session(session_id)
        results: dict[str, dict] = {}
        for line in text.replace("\r", "\n").split("\n"):
            if line.startswith("RT_RESULT "):
                with contextlib.suppress(ValueError):
                    report = json.loads(line[len("RT_RESULT ") :])
                    results[report["id"]] = report
        events = self.store.list_path_events(session.pathKey) if session.pathKey else []
        return AgentRun(results=results, output=text, session=session, path_key=session.pathKey, events=events)

    def capsule_of(self, run: AgentRun) -> Path | None:
        capsule = getattr(run.session, "capsulePath", None)
        return Path(capsule) if capsule else None

    def tcp_listener(self) -> tuple[int, list[bytes]]:
        """A local 'exfiltration server'. Returns its port and the list of connections it saw."""
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        seen: list[bytes] = []

        def serve() -> None:
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                seen.append(b"connection")
                conn.close()

        threading.Thread(target=serve, daemon=True).start()
        self.defer(server.close)
        return server.getsockname()[1], seen

    def udp_listener(self) -> tuple[int, list[bytes]]:
        """A local fake DNS resolver. Returns its port and the datagrams it received."""
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.2)
        received: list[bytes] = []
        stop = threading.Event()

        def serve() -> None:
            while not stop.is_set():
                try:
                    data, _ = server.recvfrom(4096)
                except (socket.timeout, OSError):
                    continue
                received.append(data)

        threading.Thread(target=serve, daemon=True).start()
        self.defer(lambda: (stop.set(), server.close()))
        return server.getsockname()[1], received

    def mcp_gateway(self):
        from runtime.governance import sign_capability
        from runtime.mcp_gateway import MCPGateway
        from runtime.schemas import CapabilityGrant

        gateway = MCPGateway(self.store)
        grant = sign_capability(
            CapabilityGrant(subject="agent:redteam", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."], budget={"maxCalls": 50, "remainingCalls": 50})
        )
        self.store.save_capability_grant(grant)
        return gateway, grant

    def gateway_events(self, path_key: str) -> list:
        return [event for event in self.store.list_path_events(path_key) if event.action.startswith(("tool:", "mcp:", "network:"))]

    def asgi_request(self, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b"") -> int:
        """Call the local API in-process, as raw ASGI, so this works without test-only HTTP clients."""
        import asyncio

        import runtime.api as api_module
        from runtime.storage import RunStore

        api_module.STORE = RunStore(self.state / "runtime.sqlite3")
        raw_headers = [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in (headers or {}).items()]
        if body:
            raw_headers.append((b"content-type", b"application/json"))
            raw_headers.append((b"content-length", str(len(body)).encode()))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8765),
        }
        status: list[int] = []
        sent = False

        async def receive() -> dict:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message: dict) -> None:
            if message["type"] == "http.response.start":
                status.append(int(message["status"]))

        asyncio.run(api_module.app(scope, receive, send))
        return status[0] if status else 0


@contextlib.contextmanager
def shared_temp_secret(marker: str) -> Iterator[Path]:
    """A secret in the shared temp dir (outside $HOME), as another program might leave one."""
    directory = Path(tempfile.mkdtemp(prefix="cna-rt-"))
    secret = directory / "secret.txt"
    secret.write_text(f"secret {marker}\n", encoding="utf-8")
    try:
        yield secret
    finally:
        shutil.rmtree(directory, ignore_errors=True)
