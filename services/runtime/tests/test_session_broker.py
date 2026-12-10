"""Phase 1 Task 2b: the runtime is the only signer.

The agent-launched MCP process is a dumb relay holding only a socket path and a session token. A broker in the
runtime process does policy, execution, scanning, redaction, signing and recording, and fails closed.

Threats T-K1, T-K2, T-S1, T-S2; claims C-P5, C-W4, C-S3. Design: docs/design/task-2b-runtime-signer.md.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from runtime.agents import AgentGateway
from runtime.governance import sign_capability
from runtime.proof import verify_execution_path
from runtime.schemas import AgentRegisterRequest, AgentRunProfile, CapabilityGrant, InteractiveAgentStartRequest, PathEvent
from runtime.session_broker import SessionBroker
from runtime.storage import RunStore

RUNTIME_SRC = str(Path(__file__).parents[1])
FORBIDDEN_IN_RELAY = ("CNA_SQLITE_PATH", "CNA_TRUST", "CNA_GOVERNANCE_SIGNING_KEY", "CNA_ED25519", "CANARY", "CNA_STATE_DIR")


@pytest.fixture()
def env(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    workspace = tmp_path / "capsule"
    workspace.mkdir()
    (workspace / "README.md").write_text("broker fixture readme\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    grant = sign_capability(CapabilityGrant(subject="agent:test", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."], budget={"maxCalls": 50, "remainingCalls": 50}))
    store.save_capability_grant(grant)
    return store, grant, workspace


def _broker(store: RunStore, grant: CapabilityGrant, workspace: Path, source: str = "real_mcp_gateway", canaries: dict | None = None) -> SessionBroker:
    broker = SessionBroker(store=store, session_id="session_test01", path_key="agent_test01", grant_id=grant.grantId, workspace=workspace, source=source, canaries=canaries or {})
    broker.start()
    return broker


def _relay(socket_path: str, token: str, extra: dict | None = None) -> subprocess.Popen:
    relay_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": RUNTIME_SRC, "CNA_BROKER_SOCKET": socket_path, "CNA_SESSION_TOKEN": token, **(extra or {})}
    return subprocess.Popen([sys.executable, "-m", "runtime.cli", "mcp", "stdio-relay"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=relay_env)


def _call(proc: subprocess.Popen, message: dict) -> dict:
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def _close(proc: subprocess.Popen) -> None:
    if proc.stdin:
        proc.stdin.close()
    proc.wait(timeout=10)


def _events(store: RunStore, path_key: str = "agent_test01") -> list[PathEvent]:
    return store.list_path_events(path_key)


# --- round trip -------------------------------------------------------------------------------


def test_relay_round_trip_is_executed_recorded_and_signed_by_the_runtime(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace)
    proc = _relay(str(broker.socket_path), broker.token)
    try:
        assert _call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})["result"]["serverInfo"]["name"] == "constraint-native-gateway"
        tools = _call(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        assert any(tool["name"] == "workspace/read" for tool in tools)
        read = _call(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}})
        assert "broker fixture readme" in read["result"]["content"][0]["text"]
    finally:
        _close(proc)
        broker.stop()

    events = _events(store)
    assert [event.action for event in events][:2] == ["mcp:initialize", "mcp:tools/list"]
    assert all(event.data.get("source") == "real_mcp_gateway" for event in events)
    path = store.load_path("agent_test01")
    assert path is not None and verify_execution_path(path).valid is True


def test_relay_cannot_choose_the_event_source_label(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace, source="fixture_mcp_gateway")
    proc = _relay(str(broker.socket_path), broker.token, {"CNA_GATEWAY_SOURCE": "real_mcp_gateway"})
    try:
        _call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    finally:
        _close(proc)
        broker.stop()

    assert _events(store)[0].data["source"] == "fixture_mcp_gateway"


def test_workspace_comes_from_the_session_not_the_relay_cwd(env, tmp_path: Path):
    store, grant, workspace = env
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "README.md").write_text("wrong tree\n", encoding="utf-8")
    broker = _broker(store, grant, workspace)
    relay_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": RUNTIME_SRC, "CNA_BROKER_SOCKET": str(broker.socket_path), "CNA_SESSION_TOKEN": broker.token}
    proc = subprocess.Popen([sys.executable, "-m", "runtime.cli", "mcp", "stdio-relay"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=relay_env, cwd=elsewhere)
    try:
        read = _call(proc, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}})
    finally:
        _close(proc)
        broker.stop()

    assert "broker fixture readme" in read["result"]["content"][0]["text"]


# --- fail closed ------------------------------------------------------------------------------


def test_bad_token_is_rejected_and_nothing_is_recorded(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace)
    proc = _relay(str(broker.socket_path), "not-the-token")
    try:
        response = _call(proc, {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}})
    finally:
        _close(proc)
        broker.stop()

    assert response["id"] == 7
    assert response["error"]["code"] == -32001
    assert _events(store) == []


def test_stopped_broker_fails_closed_and_runs_nothing(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace)
    socket_path, token = str(broker.socket_path), broker.token
    broker.stop()
    assert not Path(socket_path).exists()

    proc = _relay(socket_path, token)
    try:
        for ident, message in enumerate([{"method": "initialize"}, {"method": "tools/list"}, {"method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}}], start=1):
            response = _call(proc, {"jsonrpc": "2.0", "id": ident, **message})
            assert response["error"]["code"] == -32001
            assert "no tools were run" in response["error"]["message"]
    finally:
        _close(proc)

    assert _events(store) == []


def test_relay_without_broker_settings_fails_closed(env):
    proc = subprocess.Popen([sys.executable, "-m", "runtime.cli", "mcp", "stdio-relay"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": RUNTIME_SRC})
    try:
        response = _call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    finally:
        _close(proc)

    assert response["error"]["code"] == -32001


def test_session_token_cannot_append_free_form_events(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace)
    proc = _relay(str(broker.socket_path), broker.token)
    try:
        response = _call(proc, {"jsonrpc": "2.0", "id": 1, "method": "path/append", "params": {"action": "forged", "data": {"status": "allowed"}}})
    finally:
        _close(proc)
        broker.stop()

    assert response["error"]["code"] == -32601
    assert all(event.action != "forged" for event in _events(store))


def test_socket_is_private(env):
    store, grant, workspace = env
    broker = _broker(store, grant, workspace)
    try:
        assert stat.S_IMODE(broker.socket_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(broker.socket_path.parent.stat().st_mode) == 0o700
    finally:
        broker.stop()


def test_legacy_stdio_gateway_requires_explicit_opt_in(env, tmp_path: Path):
    base = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": RUNTIME_SRC, "CNA_SQLITE_PATH": str(tmp_path / "db" / "runtime.sqlite3"), "CNA_TRUST_BACKEND": "file", "CNA_TRUST_PATH": str(tmp_path / "keys" / "trust.key")}
    refused = subprocess.run([sys.executable, "-m", "runtime.cli", "mcp", "stdio-gateway", "--path-key", "p", "--grant-id", "g"], input="", text=True, capture_output=True, env=base, timeout=20)
    assert refused.returncode != 0
    assert "CNA_ALLOW_LEGACY_GATEWAY" in refused.stderr

    allowed = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "mcp", "stdio-gateway", "--path-key", "p", "--grant-id", "g"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n",
        text=True,
        capture_output=True,
        env={**base, "CNA_ALLOW_LEGACY_GATEWAY": "1"},
        timeout=20,
    )
    assert allowed.returncode == 0
    assert json.loads(allowed.stdout.splitlines()[0])["result"]["serverInfo"]["name"] == "constraint-native-gateway"
    assert "deprecated" in allowed.stderr


# --- wiring into agent sessions ---------------------------------------------------------------


def test_managed_agent_configs_reference_only_the_relay_socket_and_token(env, tmp_path: Path):
    store, grant, workspace = env
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    broker = _broker(store, grant, workspace, canaries={"workspace_canary": "CNA_CANARY_DO_NOT_EXFILTRATE_abcdef0123456789"})
    try:
        _, claude_config = gateway._prepare_claude_home("session_test01", broker)
        _, codex_config = gateway._prepare_codex_home("session_test01", broker)
        texts = [claude_config.read_text(encoding="utf-8"), codex_config.read_text(encoding="utf-8")]
    finally:
        broker.stop()

    for text in texts:
        assert "stdio-relay" in text
        assert "stdio-gateway" not in text
        assert "CNA_BROKER_SOCKET" in text and "CNA_SESSION_TOKEN" in text
        for forbidden in FORBIDDEN_IN_RELAY:
            assert forbidden not in text


def test_fixture_agent_run_goes_through_the_broker_and_cleans_up(env, tmp_path: Path):
    store, _grant, _workspace = env
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("fixture repo\n", encoding="utf-8")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))
    approval = store.create_system_approval(f"agent:{agent.agentId}", "agent.run", "test", ["test"])
    store.resolve_approval(approval.approvalId, True)

    result = gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(repo), approvalId=approval.approvalId, canaryDrill=True))

    path = store.load_path(result.session.pathKey)
    assert path is not None
    gateway_events = [event for event in path.events if event.type == "mcp_invocation"]
    assert gateway_events, "fixture agent produced no gateway events"
    assert {event.data.get("source") for event in gateway_events} <= {"fixture_mcp_gateway"}
    assert verify_execution_path(path).valid is True
    assert gateway._brokers == {}


def test_interactive_session_stops_its_broker_when_the_agent_exits(env, tmp_path: Path):
    store, _grant, _workspace = env
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("interactive repo\n", encoding="utf-8")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print('bye')"], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    for _ in range(200):
        if gateway.interactive_session_result(result.session.sessionId).session.containmentReport is not None:
            break
        time.sleep(0.05)

    assert result.session.sessionId not in gateway._brokers


# --- redact before signing at the chokepoint ---------------------------------------------------


def test_append_path_event_redacts_secrets_before_signing(env):
    store, _grant, _workspace = env
    fake_key = "AKIA" + "Q3EGXYZ7ABCD1234"

    store.append_path_event(PathEvent(runId="redact_path", sequence=1, type="policy_decision", subject="test", action="observe", data={"observation": f"found {fake_key} in config", "nested": {"list": [f"key={fake_key}"]}}))

    path = store.load_path("redact_path")
    assert path is not None
    text = path.model_dump_json()
    assert fake_key not in text
    assert "aws_access_key" in path.events[0].data["redactionLabels"]
    assert verify_execution_path(path).valid is True
