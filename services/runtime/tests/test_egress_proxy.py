"""Phase 2.3: network egress broker — a per-session CONNECT proxy that allows only listed hosts and records
every attempt as a signed path event.

Threat T-C3 (exfiltration); claim surface for the Phase 4 containment badge ("Network: proxy allowlist").
Without the Phase 2.2 sandbox the proxy is advisory (a process can ignore HTTPS_PROXY); tests here cover the
broker itself.
"""

from __future__ import annotations

import base64
import socket
import threading
from pathlib import Path

import pytest

from runtime.egress import EgressProxy, host_allowed
from runtime.proof import verify_execution_path
from runtime.storage import RunStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    return RunStore(tmp_path / "runtime.sqlite3")


@pytest.fixture()
def upstream():
    """A tiny TCP server that echoes one line back, prefixed."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    connections: list[int] = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            connections.append(1)
            with conn:
                data = conn.recv(1024)
                conn.sendall(b"upstream:" + data)

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1], connections
    server.close()


def _auth_header(token: str) -> str:
    return "Proxy-Authorization: Basic " + base64.b64encode(f"cna:{token}".encode()).decode()


def _connect(proxy: EgressProxy, target: str, auth: str | None) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if auth:
        lines.append(auth)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    status = b""
    while b"\r\n\r\n" not in status:
        chunk = sock.recv(1024)
        if not chunk:
            break
        status += chunk
    return sock, status


def _events(store: RunStore, key: str = "agent_egress"):
    return [event for event in store.list_path_events(key) if event.action.startswith("network:")]


# --- host matching ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host,allowed,expected",
    [
        ("api.anthropic.com", ["api.anthropic.com"], True),
        ("API.Anthropic.com", ["api.anthropic.com"], True),
        ("api.anthropic.com.evil.example", ["api.anthropic.com"], False),
        ("evilapi.anthropic.com", ["api.anthropic.com"], False),
        ("a.example.com", ["*.example.com"], True),
        ("example.com", ["*.example.com"], False),
        ("evilexample.com", ["*.example.com"], False),
        ("93.184.216.34", ["example.com"], False),
        ("anything.com", [], False),
    ],
)
def test_host_matching(host: str, allowed: list[str], expected: bool):
    assert host_allowed(host, allowed) is expected


# --- proxy behaviour --------------------------------------------------------------------------


def test_allowed_host_is_tunnelled_and_recorded(store: RunStore, upstream):
    port, connections = upstream
    proxy = EgressProxy(store, "agent_egress", ["localhost"]).start()
    try:
        sock, status = _connect(proxy, f"localhost:{port}", _auth_header(proxy.token))
        assert status.startswith(b"HTTP/1.1 200")
        sock.sendall(b"hello")
        assert sock.recv(1024) == b"upstream:hello"
        sock.close()
    finally:
        proxy.stop()

    events = _events(store)
    assert events[0].action == "network:connect"
    assert events[0].data["host"] == "localhost" and events[0].data["allowed"] is True
    closes = [event for event in events if event.action == "network:close"]
    assert closes and closes[0].data["bytesUp"] == 5 and closes[0].data["bytesDown"] == len(b"upstream:hello")
    path = store.load_path("agent_egress")
    assert path is not None and verify_execution_path(path).valid is True


def test_unlisted_host_is_refused_without_contacting_it(store: RunStore, upstream):
    port, connections = upstream
    proxy = EgressProxy(store, "agent_egress", ["api.anthropic.com"]).start()
    try:
        sock, status = _connect(proxy, f"localhost:{port}", _auth_header(proxy.token))
        sock.close()
    finally:
        proxy.stop()

    assert status.startswith(b"HTTP/1.1 403")
    assert connections == []
    event = _events(store)[0]
    assert event.data["allowed"] is False and event.data["reason"] == "host not in allowlist"


@pytest.mark.parametrize("auth", [None, "Proxy-Authorization: Basic " + base64.b64encode(b"cna:wrong").decode()])
def test_missing_or_wrong_proxy_credentials_are_refused(store: RunStore, upstream, auth):
    port, connections = upstream
    proxy = EgressProxy(store, "agent_egress", ["localhost"]).start()
    try:
        sock, status = _connect(proxy, f"localhost:{port}", auth)
        sock.close()
    finally:
        proxy.stop()

    assert status.startswith(b"HTTP/1.1 407")
    assert connections == []
    assert _events(store)[0].data["reason"] == "proxy credentials missing or invalid"


def test_plain_http_requests_are_refused_and_recorded(store: RunStore):
    proxy = EgressProxy(store, "agent_egress", ["example.com"]).start()
    try:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        sock.sendall(("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n" + _auth_header(proxy.token) + "\r\n\r\n").encode())
        status = sock.recv(1024)
        sock.close()
    finally:
        proxy.stop()

    assert status.startswith(b"HTTP/1.1 403")
    assert _events(store)[0].data["reason"] == "only CONNECT tunnels are supported"


def test_proxy_listens_on_loopback_only_and_stops_cleanly(store: RunStore):
    proxy = EgressProxy(store, "agent_egress", ["example.com"]).start()
    host, port = proxy.address
    proxy.stop()

    assert host == "127.0.0.1"
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1)


def test_proxy_env_points_clients_at_the_broker_with_credentials(store: RunStore):
    proxy = EgressProxy(store, "agent_egress", ["example.com"]).start()
    try:
        env = proxy.client_env()
    finally:
        proxy.stop()

    assert env["HTTPS_PROXY"] == env["https_proxy"] == env["HTTP_PROXY"] == env["http_proxy"]
    assert env["HTTPS_PROXY"].startswith("http://cna:")
    assert f"@127.0.0.1:{proxy.port}" in env["HTTPS_PROXY"]
    assert env["NO_PROXY"] == ""


# --- opt-in wiring into interactive sessions ---------------------------------------------------


@pytest.mark.parametrize(
    ("sandbox_mode", "network_label"),
    [
        # No OS sandbox: the agent could ignore HTTPS_PROXY, so the allowlist is only advisory.
        ("off", "proxy-allowlist-advisory"),
        # macOS sandbox: direct network is denied, only the broker socket and the proxy port are reachable.
        ("macos", "proxy-allowlist"),
    ],
)
def test_interactive_session_uses_the_egress_proxy_when_an_allowlist_is_configured(store: RunStore, tmp_path: Path, monkeypatch, sandbox_mode: str, network_label: str):
    import json
    import sys
    import time

    from runtime.agents import AgentGateway
    from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
    from tests.sandbox_modes import sandbox_off, stand_in_sandbox

    # The host's sandbox mode is pinned, so each case asserts the same label on Linux and macOS.
    if sandbox_mode == "off":
        sandbox_off(monkeypatch)
    else:
        stand_in_sandbox(tmp_path, monkeypatch)
    monkeypatch.setenv("CNA_EGRESS_ALLOW", "example.com, *.example.org")
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "README.md").write_text("egress fixture\n", encoding="utf-8")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    dump = "import json, os\nprint('ENV:' + json.dumps({k: v for k, v in os.environ.items() if 'proxy' in k.lower()}), flush=True)\n"
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="env-dump", name="Env Dump", executable=sys.executable, arguments=["-u", "-c", dump], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(tmp_path / "repo"), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    text = ""
    for _ in range(200):
        text = "".join(event.text for event in gateway.interactive_session_result(result.session.sessionId).output)
        if gateway.interactive_session_result(result.session.sessionId).session.containmentReport is not None and "ENV:" in text:
            break
        time.sleep(0.05)
    proxies = json.loads(text.split("ENV:", 1)[1].splitlines()[0])
    session = gateway.get_session(result.session.sessionId)

    assert proxies["HTTPS_PROXY"].startswith("http://cna:") and "@127.0.0.1:" in proxies["HTTPS_PROXY"]
    assert session.containment is not None and session.containment.network == network_label
    assert any("example.com" in note for note in session.containment.basis)
    port = int(proxies["HTTPS_PROXY"].rsplit(":", 1)[1])
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1)  # stopped with the session


def test_no_proxy_is_started_without_an_allowlist(store: RunStore, tmp_path: Path, monkeypatch):
    import sys

    from runtime.agents import AgentGateway
    from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest

    monkeypatch.delenv("CNA_EGRESS_ALLOW", raising=False)
    (tmp_path / "repo").mkdir()
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print(1)"], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(tmp_path / "repo"), useLiveModel=False, canaryDrill=False, launchedFrom="app"))

    assert gateway._egress == {}
    assert result.session.containment is not None and result.session.containment.network != "proxy-allowlist-advisory"
