"""Per-session MCP broker: the runtime is the only signer (Phase 1 Task 2b).

The MCP server an agent launches is a relay (``runtime.cli mcp stdio-relay``) that knows only a Unix socket path
and a session token. This broker, running inside the runtime process that launched the session, answers its
requests: policy, tool execution, secret/injection scanning, redaction, signing and recording all happen here.
The relay holds no database path, trust key or canary values. See docs/design/task-2b-runtime-signer.md.

Wire format (one JSON object per line, both directions):
  relay → broker  {"token": "<session token>", "message": <MCP JSON-RPC request>}
  broker → relay  {"message": <MCP JSON-RPC response or null>}  |  {"error": "unauthorized"}
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import tempfile
import threading
from pathlib import Path
from secrets import compare_digest

from .mcp_gateway import MCPGateway, handle_mcp_request
from .state_paths import default_state_dir, ensure_private_dir
from .storage import RunStore

# sockaddr_un.sun_path is 104 bytes on macOS (108 on Linux); stay well below.
MAX_SOCKET_PATH = 100
BROKER_UNAVAILABLE = -32001
MAX_LINE_BYTES = 4 * 1024 * 1024


def _socket_dir() -> Path:
    preferred = default_state_dir() / "run"
    if len(str(preferred / "0123456789ab.sock")) <= MAX_SOCKET_PATH:
        return ensure_private_dir(preferred, restrict_existing=True)
    # Long state dirs (e.g. macOS test temp paths) don't fit in sun_path: use a private short temp dir.
    return Path(tempfile.mkdtemp(prefix="cna-", dir="/tmp"))


class SessionBroker:
    def __init__(
        self,
        store: RunStore,
        session_id: str,
        path_key: str,
        grant_id: str,
        workspace: Path,
        source: str,
        canaries: dict[str, str],
    ) -> None:
        self.store = store
        self.session_id = session_id
        self.path_key = path_key
        self.grant_id = grant_id
        self.workspace = Path(workspace)
        self.source = source
        self.canaries = dict(canaries)
        self.token = secrets.token_urlsafe(32)
        self._dir = _socket_dir()
        self._owns_dir = not str(self._dir).startswith(str(default_state_dir()))
        self.socket_path = (self._dir / f"{secrets.token_hex(6)}.sock").resolve()
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._gateway = MCPGateway(store)

    # -- lifecycle -------------------------------------------------------------------------------

    def start(self) -> "SessionBroker":
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        previous_umask = os.umask(0o177)
        try:
            server.bind(str(self.socket_path))
        finally:
            os.umask(previous_umask)
        os.chmod(self.socket_path, 0o600)
        server.listen(8)
        server.settimeout(0.2)
        self._server = server
        self._thread = threading.Thread(target=self._serve, name=f"cna-broker-{self.session_id}", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop serving and revoke the token. Relays then fail closed."""
        self._stopped.set()
        self.token = ""
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        if self._owns_dir:
            shutil.rmtree(self._dir, ignore_errors=True)

    def relay_env(self) -> dict[str, str]:
        """Everything the relay needs. Deliberately nothing else (no DB, trust or canary settings)."""
        return {"CNA_BROKER_SOCKET": str(self.socket_path), "CNA_SESSION_TOKEN": self.token}

    # -- serving ---------------------------------------------------------------------------------

    def _serve(self) -> None:
        while not self._stopped.is_set():
            server = self._server
            if server is None:
                return
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            reader = conn.makefile("rb")
            for raw in reader:
                if self._stopped.is_set():
                    return
                if len(raw) > MAX_LINE_BYTES:
                    self._send(conn, {"error": "request too large"})
                    return
                try:
                    envelope = json.loads(raw)
                except json.JSONDecodeError:
                    self._send(conn, {"error": "malformed request"})
                    return
                token = str(envelope.get("token") or "") if isinstance(envelope, dict) else ""
                if not self.token or not compare_digest(token, self.token):
                    self._send(conn, {"error": "unauthorized"})
                    return
                message = envelope.get("message")
                if not isinstance(message, dict):
                    self._send(conn, {"error": "malformed request"})
                    return
                self._send(conn, {"message": self._answer(message)})

    def _answer(self, message: dict) -> dict | None:
        grant = self.store.load_capability_grant(self.grant_id)
        try:
            return handle_mcp_request(self._gateway, self.path_key, grant, message, self.source, workspace=self.workspace, canaries=self.canaries)
        except Exception as exc:  # report, never crash the broker
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32603, "message": f"broker error: {exc}"}}

    @staticmethod
    def _send(conn: socket.socket, payload: dict) -> None:
        try:
            conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        except OSError:
            pass


# -- relay side (runs in the agent's process tree) ---------------------------------------------


def run_stdio_relay(stdin, stdout) -> None:
    """Forward MCP JSON-RPC lines from stdin to the session broker; fail closed on any problem."""
    socket_path = os.getenv("CNA_BROKER_SOCKET", "")
    token = os.getenv("CNA_SESSION_TOKEN", "")
    conn: socket.socket | None = None
    reader = None

    def unavailable(request_id, why: str) -> dict:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": BROKER_UNAVAILABLE, "message": f"Constraint Native broker unavailable ({why}); no tools were run"}}

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n")
            stdout.flush()
            continue
        request_id = message.get("id") if isinstance(message, dict) else None
        is_notification = isinstance(message, dict) and "id" not in message
        response: dict | None
        if not socket_path or not token:
            response = unavailable(request_id, "no session configured")
        else:
            try:
                if conn is None:
                    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    conn.settimeout(120)
                    conn.connect(socket_path)
                    reader = conn.makefile("rb")
                conn.sendall((json.dumps({"token": token, "message": message}, separators=(",", ":")) + "\n").encode("utf-8"))
                raw = reader.readline() if reader else b""
                if not raw:
                    raise ConnectionError("broker closed the connection")
                reply = json.loads(raw)
                if "error" in reply:
                    response = unavailable(request_id, str(reply["error"]))
                    conn.close()
                    conn, reader = None, None
                else:
                    response = reply.get("message")
            except (OSError, ConnectionError, json.JSONDecodeError) as exc:
                response = unavailable(request_id, type(exc).__name__)
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
                conn, reader = None, None
        if response is not None and not is_notification:
            stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            stdout.flush()
