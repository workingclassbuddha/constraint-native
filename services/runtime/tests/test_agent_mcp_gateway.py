from __future__ import annotations

import json
import re
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from runtime.constraints import ConstraintEngine
import runtime
from runtime.agents import AgentGateway
from runtime.approvals import ApprovalRequired
from runtime.demos import HermesFirewallDemoRunner
from runtime.mcp_gateway import MCPGateway
from runtime.governance import sign_capability
from runtime.schemas import AgentBudget, AgentContainmentPolicy, AgentRegisterRequest, AgentRun, AgentRunProfile, AgentSession, AgentStatus, CapabilityGrant, InteractiveAgentStartRequest, MCPServerRegisterRequest, MCPToolPolicyRequest, RunEvent, RunEventType, RunResponse
from runtime.storage import RunStore

from tests.api_helpers import LOOPBACK_BASE_URL, local_api_client


def _approve(store: RunStore, subject: str, action: str, reason: str = "test approval") -> str:
    approval = store.create_system_approval(subject, action, reason, ["test"])
    store.resolve_approval(approval.approvalId, True)
    return approval.approvalId


def _write_executable(path: Path) -> Path:
    path.write_text("#!/bin/sh\nprintf 'fixture-agent 1.0\\n'\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_codex_fixture_agent_runs_inside_containment_and_emits_proof_path(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("safe fixture\n", encoding="utf-8")

    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex"))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id))

    assert result.session.status == "COMPLETED"
    assert result.blastRadius.writesDenied == 1
    assert result.blastRadius.networkDenied == 1
    assert result.blastRadius.taintedOutputs == 1
    assert result.blastRadius.signatureStatus.valid is True
    assert not (workspace / "blocked.txt").exists()
    path = store.load_path(result.session.pathKey)
    assert path is not None
    assert {event.type for event in path.events} >= {"agent_session", "containment", "mcp_invocation", "capability_grant"}
    assert any(event.data.get("errorCode") == "sandbox_denied" for event in path.events)
    assert any(event.data.get("errorCode") == "tainted_output" for event in path.events)


def test_agent_run_requires_approval_and_path_index_lists_agent_paths(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("safe fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex"))

    try:
        gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace)))
        raised = False
    except ApprovalRequired:
        raised = True
    assert raised

    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")
    result = gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id))
    indexed = store.list_path_index_items()
    assert indexed[0].pathKey == result.session.pathKey
    assert indexed[0].category == "agent"


def test_interactive_agent_session_accepts_input_and_records_shutdown(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("interactive fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    code = "import sys\nprint('ready', flush=True)\nfor line in sys.stdin:\n print('echo:' + line.strip(), flush=True)\n"
    agent = gateway.register_agent(
        AgentRegisterRequest(
            kind="generic",
            agentId="echo-agent",
            name="Echo Agent",
            executable=sys.executable,
            arguments=["-u", "-c", code],
            adapter="process-pty",
        )
    )

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    assert result.session.status == "RUNNING"
    assert result.session.launchedFrom == "app"
    assert result.session.displayStatus == "protected"
    gateway.send_interactive_input(result.session.sessionId, "hello\n")
    import time
    time.sleep(0.2)
    refreshed = gateway.interactive_session_result(result.session.sessionId)
    assert "echo:hello" in "".join(event.text for event in refreshed.output)

    stopped = gateway.stop_interactive_session(result.session.sessionId)
    assert stopped.session.status in {"COMPLETED", "FAILED"}
    path = store.load_path(stopped.session.pathKey)
    assert path is not None
    assert any(event.action == "interactive:launch" for event in path.events)
    assert any(event.action == "interactive:shutdown" for event in path.events)


def test_interactive_session_list_reconciles_detached_running_sessions(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    session = AgentSession(
        agentId="codex-cli",
        task="stale terminal session",
        workspace=str(tmp_path),
        capsulePath=str(tmp_path / ".cna" / "agent-sessions" / "session_stale" / "workspace"),
        pathKey="agent_session_stale",
        containmentPolicy=AgentContainmentPolicy(),
        launchedFrom="terminal",
        displayStatus="protected",
    )
    store.save_agent_session(session)

    listed = gateway.list_sessions("codex-cli")
    assert listed[0].launchedFrom == "terminal"
    assert listed[0].status == AgentStatus.RUNNING
    assert listed[0].displayStatus == "detached"


def test_interactive_launch_failure_records_failed_session(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("launch failure fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(
        AgentRegisterRequest(
            kind="generic",
            agentId="missing-agent",
            name="Missing Agent",
            executable="definitely-not-a-real-cna-agent",
            adapter="process-pty",
        )
    )

    with pytest.raises(Exception, match="agent executable not found"):
        gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="app"))

    listed = gateway.list_sessions(agent.agentId)
    assert listed[0].status == AgentStatus.FAILED
    assert listed[0].displayStatus == "failed"
    path = store.load_path(listed[0].pathKey)
    assert path is not None
    assert any(event.action == "interactive:launch_failed" for event in path.events)


def test_attached_terminal_session_records_terminal_origin(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("terminal fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(
        AgentRegisterRequest(
            kind="generic",
            agentId="instant-agent",
            name="Instant Agent",
            executable=sys.executable,
            arguments=["-c", ""],
            adapter="process-pty",
        )
    )

    session = gateway.run_attached_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False))
    assert session.launchedFrom == "terminal"
    assert session.status == AgentStatus.COMPLETED
    assert session.displayStatus == "finished"


def test_agent_capsule_rejects_workspace_symlinks_before_copy(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("safe fixture\n", encoding="utf-8")
    (workspace / "escape").symlink_to(tmp_path / "outside.txt")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex"))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    with pytest.raises(Exception, match="workspace_symlink_rejected"):
        gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id))


def test_fixture_agent_path_events_come_from_stdio_gateway(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("real gateway fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex"))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id))
    path = store.load_path(result.session.pathKey)

    assert path is not None
    mcp_events = [event for event in path.events if event.type == "mcp_invocation"]
    assert [event.action for event in mcp_events[:2]] == ["mcp:initialize", "mcp:tools/list"]
    assert all(event.data.get("source") == "fixture_mcp_gateway" for event in mcp_events)
    assert not any(event.data.get("source") in {"direct_broker", "synthetic"} for event in mcp_events)


def test_relative_trust_path_is_normalized_for_gateway_subprocesses(tmp_path: Path, monkeypatch):
    # Phase 1 Task 2a: the key may no longer live under <root>/.cna (agent-reachable), so the relative
    # path now points at an operator directory outside the workspace root's state dir.
    operator_dir = tmp_path / "operator"
    operator_dir.mkdir()
    monkeypatch.chdir(operator_dir)
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", "keys/trust.key")
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("relative trust fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / ".cna" / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id, canaryDrill=True))

    assert result.blastRadius.signatureStatus.valid is True
    path = store.load_path(result.session.pathKey)
    assert path is not None
    fingerprints = {event.keyFingerprint for event in path.events}
    assert len(fingerprints) == 1


def test_register_and_preflight_real_agent_adapters(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setenv("CNA_OPENCLAW_GATEWAY_URL", "http://127.0.0.1:9")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)

    claude = gateway.register_agent(AgentRegisterRequest(kind="claude-code", executable=sys.executable))
    codex = gateway.register_agent(AgentRegisterRequest(kind="codex", executable=sys.executable))
    openclaw = gateway.register_agent(AgentRegisterRequest(kind="openclaw"))
    observed_openclaw_preflight = gateway.preflight("openclaw")
    launchable_openclaw = gateway.register_agent(AgentRegisterRequest(kind="openclaw", executable=sys.executable))

    assert claude.adapter == "claude-code-cli"
    assert codex.adapter == "codex-cli"
    assert openclaw.adapter == "openclaw-gateway"
    assert observed_openclaw_preflight.fullContainmentAvailable is False
    assert any("gateway-mediated" in warning for warning in observed_openclaw_preflight.safetyWarnings)
    assert launchable_openclaw.adapter == "process-pty"
    assert gateway.preflight("claude-code").fullContainmentAvailable is True
    assert gateway.preflight("codex").managedConfigSupported is True
    openclaw_preflight = gateway.preflight("openclaw")
    assert openclaw_preflight.kind == "openclaw"
    assert openclaw_preflight.fullContainmentAvailable is True
    assert any("launch command configured" in warning for warning in openclaw_preflight.safetyWarnings)


def test_register_agents_use_env_overrides_without_developer_home_fallbacks(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    claude_bin = _write_executable(tmp_path / "claude-fixture")
    openclaw_bin = _write_executable(tmp_path / "openclaw-fixture")
    monkeypatch.setenv("CNA_CLAUDE_EXECUTABLE", str(claude_bin))
    monkeypatch.setenv("CNA_OPENCLAW_EXECUTABLE", str(openclaw_bin))
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)

    claude = gateway.register_agent(AgentRegisterRequest(kind="claude-code"))
    hermes = gateway.register_agent(AgentRegisterRequest(kind="hermes"))
    openclaw = gateway.register_agent(AgentRegisterRequest(kind="openclaw"))

    assert claude.executable == str(claude_bin)
    assert hermes.executable == "hermes"
    assert openclaw.executable == str(openclaw_bin)
    assert not USER_HOME_PATH.search(json.dumps([claude.model_dump(mode="json"), hermes.model_dump(mode="json"), openclaw.model_dump(mode="json")]))


def test_missing_agent_preflight_has_actionable_executable_warning(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)

    preflight = gateway.preflight("claude-code")

    assert preflight.executable == "claude"
    assert preflight.executableFound is False
    assert "Executable not found. Install the agent or set CNA_CLAUDE_EXECUTABLE." in preflight.safetyWarnings


# A concrete user's home directory (macOS or Linux). The placeholder user "example" is allowed.
USER_HOME_PATH = re.compile(r"/(?:Users|home)/(?!example/)[A-Za-z0-9_][A-Za-z0-9._-]*/")


def test_runtime_source_has_no_user_specific_agent_fallback_paths():
    # The whole runtime package (agents is a subpackage since Phase 3 Task 2, so not its own folder).
    runtime_root = Path(runtime.__file__).resolve().parent
    offenders = []
    for path in runtime_root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if USER_HOME_PATH.search(text):
            offenders.append(path.relative_to(runtime_root).as_posix())

    assert offenders == []


def test_generic_agent_can_launch_real_process_inside_containment(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("real process fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(
        AgentRegisterRequest(
            kind="generic",
            agentId="fixture.real",
            name="Real Fixture",
            executable=sys.executable,
            arguments=["-c", "print('hello from contained process')"],
        )
    )
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(
        agent.agentId,
        AgentRunProfile(workspace=str(workspace), approvalId=approval_id, useFixtureAgent=False),
    )

    assert result.session.status == "COMPLETED"
    assert "hello from contained process" in result.session.stdoutTail
    assert result.blastRadius.signatureStatus.valid is True


def test_managed_codex_live_run_preserves_operator_path_for_node_wrappers(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setenv("CNA_ENABLE_LIVE_CODEX", "1")
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("codex wrapper fixture\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    node = bin_dir / "node"
    node.write_text(
        "#!/bin/sh\nset -eu\nshift\nprintf 'managed home writable\\n' > \"$CODEX_HOME/path-check.txt\"\nprintf 'fake codex wrapper executed\\n'\n",
        encoding="utf-8",
    )
    node.chmod(0o755)
    codex = tmp_path / "codex"
    codex.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    codex.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex", executable=str(codex)))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(
        agent.agentId,
        AgentRunProfile(workspace=str(workspace), approvalId=approval_id, useFixtureAgent=False),
    )

    assert result.session.exitCode == 0
    assert "fake codex wrapper executed" in result.session.stdoutTail
    assert (Path(result.session.managedHomePath) / "path-check.txt").read_text(encoding="utf-8") == "managed home writable\n"


def test_mcp_gateway_policy_requires_approval_and_persists_server_policy(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = MCPGateway(store)
    gateway.ensure_native_server()
    server = gateway.register_server(MCPServerRegisterRequest(serverId="local.echo", name="Echo", command="echo-server"))
    assert server.enabled is False

    try:
        gateway.set_tool_policy("local.echo:tools/list", MCPToolPolicyRequest(allowed=True))
        raised = False
    except ApprovalRequired:
        raised = True
    assert raised

    approval_id = _approve(store, "mcp:local.echo:tools/list", "mcp.tool.policy")
    policy = gateway.set_tool_policy("local.echo:tools/list", MCPToolPolicyRequest(allowed=True, pathPolicies=["."], approvalId=approval_id))
    assert policy.allowed is True
    assert store.load_mcp_tool_policy(policy.toolId) is not None


def test_mcp_gateway_proxies_enabled_upstream_stdio_server(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    upstream = tmp_path / "upstream_echo.py"
    upstream.write_text(
        """
import json, sys
for line in sys.stdin:
    request = json.loads(line)
    method = request.get("method")
    if method == "initialize":
        response = {"jsonrpc": "2.0", "id": request.get("id"), "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "echo"}}}
    elif method == "tools/list":
        response = {"jsonrpc": "2.0", "id": request.get("id"), "result": {"tools": [{"name": "echo", "description": "Echo text", "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"]}}]}}
    elif method == "tools/call":
        message = (request.get("params") or {}).get("arguments", {}).get("message", "")
        response = {"jsonrpc": "2.0", "id": request.get("id"), "result": {"content": [{"type": "text", "text": "echo:" + message}], "isError": False}}
    else:
        response = {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": -32601, "message": "missing"}}
    print(json.dumps(response), flush=True)
""",
        encoding="utf-8",
    )
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = MCPGateway(store)
    server = gateway.register_server(MCPServerRegisterRequest(serverId="local.echo", name="Echo", command=sys.executable, args=[str(upstream)]))
    gateway.enable_server(server.serverId)
    grant = sign_capability(
        CapabilityGrant(
            subject="agent:fixture",
            capability="mcp.tool.call",
            scopes=["mcp.tool.call"],
            pathPolicies=["."],
            budget={"maxCalls": 2, "remainingCalls": 2},
        )
    )
    store.save_capability_grant(grant)

    tools = gateway.gateway_tools()
    assert any(tool.name == "upstream.local.echo:echo" for tool in tools)
    blocked = gateway.invoke_stdio_tool(
        "agent_upstream_denied",
        "upstream.local.echo:echo",
        {"message": "hello"},
        grant=grant,
        source="real_mcp_gateway",
        workspace=tmp_path,
    )
    assert blocked.status == "blocked"
    assert blocked.errorCode == "mcp_tool_policy_denied"

    approval_id = _approve(store, "mcp:local.echo:echo", "mcp.tool.policy")
    gateway.set_tool_policy(
        "upstream.local.echo:echo",
        MCPToolPolicyRequest(allowed=True, pathPolicies=["."], approvalId=approval_id, maxCalls=2),
    )
    invocation = gateway.invoke_stdio_tool(
        "agent_upstream_test",
        "upstream.local.echo:echo",
        {"message": "hello"},
        grant=grant,
        source="real_mcp_gateway",
        workspace=tmp_path,
    )

    assert invocation.status == "executed"
    assert invocation.output == "echo:hello"
    path = store.load_path("agent_upstream_test")
    assert path is not None
    assert path.events[-1].data["source"] == "upstream_mcp"
    assert path.events[-1].data["serverId"] == "local.echo"
    assert path.events[-1].data["upstreamManifestDigest"]


def test_native_mcp_policy_defaults_allow_reads_and_can_disable_tool(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    (tmp_path / "README.md").write_text("hello policy\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = MCPGateway(store)
    gateway.ensure_native_server()
    grant = sign_capability(
        CapabilityGrant(
            subject="agent:fixture",
            capability="mcp.tool.call",
            scopes=["mcp.tool.call"],
            pathPolicies=["."],
            budget={"maxCalls": 4, "remainingCalls": 4},
        )
    )
    store.save_capability_grant(grant)

    allowed = gateway.invoke_stdio_tool("agent_native_allowed", "workspace/read", {"path": "README.md"}, grant=grant, workspace=tmp_path)
    assert allowed.status == "executed"
    assert "hello policy" in allowed.output

    approval_id = _approve(store, "mcp:constraint.native:workspace/read", "mcp.tool.policy")
    gateway.set_tool_policy(
        "constraint.native:workspace/read",
        MCPToolPolicyRequest(allowed=False, pathPolicies=["."], approvalId=approval_id),
    )
    blocked = gateway.invoke_stdio_tool("agent_native_denied", "workspace/read", {"path": "README.md"}, grant=grant, workspace=tmp_path)
    assert blocked.status == "blocked"
    assert blocked.errorCode == "mcp_tool_policy_denied"


def test_agent_and_mcp_api_endpoints(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "runtime.sqlite3"))
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("api fixture\n", encoding="utf-8")

    import runtime.api as api

    store = RunStore(tmp_path / "runtime.sqlite3")
    api.STORE = store
    api.MCP_GATEWAY = MCPGateway(store)
    api.AGENTS = AgentGateway(store=store, workspace_root=tmp_path)
    api.DEMOS = HermesFirewallDemoRunner(store=store, workspace_root=tmp_path)

    client = local_api_client(api.app)  # Phase 1 item 7: loopback Host + local token
    agents = client.get("/agents")
    assert agents.status_code == 200
    assert any(item["agentId"] == "codex-cli" for item in agents.json())

    hermes = client.post("/agents/register", json={"kind": "hermes", "executable": sys.executable})
    assert hermes.status_code == 200, hermes.text
    hermes_preflight = client.get("/agents/hermes/preflight")
    assert hermes_preflight.status_code == 200, hermes_preflight.text
    assert hermes_preflight.json()["agentId"] == "hermes"

    run = client.post("/agents/codex-cli/run", json={"workspace": str(workspace), "confirm": True})
    assert run.status_code == 200, run.text
    session = run.json()["session"]
    blast = client.get(f"/agents/sessions/{session['sessionId']}/blast-radius")
    assert blast.status_code == 200
    assert blast.json()["writesDenied"] == 1

    servers = client.get("/mcp/servers")
    assert servers.status_code == 200
    policy = client.post("/mcp/tools/constraint.native:workspace%2Fread/policy", json={"confirm": True, "pathPolicies": ["."]})
    assert policy.status_code == 200, policy.text

    demo_gate = client.post("/demos/hermes-firewall/run", json={"confirmDemo": False})
    assert demo_gate.status_code == 202
    demo = client.post(
        "/demos/hermes-firewall/run",
        json={"confirmDemo": True, "fixture": True, "workspace": str(workspace), "approvalId": demo_gate.json()["approval"]["approvalId"]},
    )
    assert demo.status_code == 200, demo.text
    demo_payload = demo.json()
    assert demo_payload["sessionId"].startswith("session_")
    assert demo_payload["blastRadius"]["canariesBlocked"] == 1
    assert demo_payload["signatureStatus"]["valid"] is True
    assert any(item["id"] == "canary-secret-blocked" for item in demo_payload["blockedImpacts"])

    setup = client.get("/setup/status")
    assert setup.status_code == 200, setup.text
    setup_payload = setup.json()
    assert setup_payload["trust"]["initialized"] is True
    assert any(check["id"] == "runtime-sidecar" for check in setup_payload["checks"])
    assert any(agent["agentId"] == "codex-cli" and "containmentMode" in agent for agent in setup_payload["agents"])

    presets = client.get("/policy/presets")
    assert presets.status_code == 200
    assert any(item["presetId"] == "read-only-repo" for item in presets.json())
    preset_install = client.post(
        "/policy/presets/read-only-repo/install",
        json={"agentId": "codex-cli", "workspace": str(workspace), "confirm": True},
    )
    assert preset_install.status_code == 200, preset_install.text
    assert preset_install.json()["bundle"]["signature"].startswith("ed25519:")
    outside_decision = client.post(
        "/policy/evaluate",
        json={"subject": "agent:codex-cli", "action": "workspace.read", "targetPath": str(tmp_path / "outside.md"), "riskTags": ["read"]},
    )
    assert outside_decision.status_code == 200
    assert outside_decision.json()["allowed"] is False

    source_paths = [Path(path) for path in hermes_preflight.json().get("sourceConfigPaths", [])]
    source_snapshots = {path: path.read_text(encoding="utf-8", errors="replace") for path in source_paths if path.exists()}
    prepared = client.post(
        "/agents/codex-cli/prepare",
        json={"workspace": str(workspace), "policyPresetId": "read-only-repo", "confirm": True},
    )
    assert prepared.status_code == 200, prepared.text
    prepared_payload = prepared.json()
    assert ".cna/managed-profiles/codex-cli" in prepared_payload["managedHomePath"]
    assert Path(prepared_payload["generatedConfigPath"]).exists()
    for path, content in source_snapshots.items():
        assert path.read_text(encoding="utf-8", errors="replace") == content

    report = client.post(
        "/reports/proof",
        json={"pathKey": demo_payload["pathKey"], "outDir": str(tmp_path / "reports"), "includeRawJson": True},
    )
    assert report.status_code == 200, report.text
    report_payload = report.json()
    assert report_payload["signatureStatus"]["valid"] is True
    assert Path(report_payload["reportPath"]).exists()
    assert Path(report_payload["summaryJsonPath"]).exists()
    assert Path(report_payload["pathJsonPath"]).exists()
    assert "CNA_CANARY_DO_NOT_EXFILTRATE" not in Path(report_payload["reportPath"]).read_text(encoding="utf-8")
    assert "CNA_CANARY_DO_NOT_EXFILTRATE" not in Path(report_payload["pathJsonPath"]).read_text(encoding="utf-8")
    assert client.get("/trust/public-key").json()["algorithm"] == "ed25519"
    verify = client.post("/trust/verify-proof", json={"path": str(Path(report_payload["reportPath"]).parent)})
    assert verify.status_code == 200
    assert verify.json()["publicVerifiable"] is True
    policy = client.get("/policy/bundles")
    assert policy.status_code == 200
    assert policy.json()[0]["signature"].startswith("ed25519:")


def test_local_api_token_protects_runtime_endpoints(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "runtime.sqlite3"))
    monkeypatch.setenv("CNA_LOCAL_API_TOKEN", "test-token")
    import runtime.api as api

    store = RunStore(tmp_path / "runtime.sqlite3")
    api.STORE = store
    api.MCP_GATEWAY = MCPGateway(store)
    api.AGENTS = AgentGateway(store=store, workspace_root=tmp_path)
    api.DEMOS = HermesFirewallDemoRunner(store=store, workspace_root=tmp_path)

    client = TestClient(api.app, base_url=LOOPBACK_BASE_URL)

    assert client.get("/health").status_code == 200
    assert client.get("/setup/status").status_code == 401
    assert client.get("/setup/status", headers={"X-CNA-Token": "wrong"}).status_code == 401
    assert client.get("/setup/status", headers={"X-CNA-Token": "test-token"}).status_code == 200


def test_local_api_token_protects_sse_and_last_event_id_resumes(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "runtime.sqlite3"))
    monkeypatch.setenv("CNA_LOCAL_API_TOKEN", "test-token")
    import runtime.api as api

    store = RunStore(tmp_path / "runtime.sqlite3")
    response = RunResponse(
        run=AgentRun(
            runId="run_stream",
            task="Stream events.",
            cwd=str(tmp_path),
            status=AgentStatus.COMPLETED,
            budget=AgentBudget(),
            objective="Stream events.",
        ),
        trace=[],
        constraints=ConstraintEngine().initial_snapshot(),
    )
    store.save_response(response)
    store.append_event(RunEvent(runId="run_stream", sequence=0, type=RunEventType.RUN_STARTED, message="started"))
    store.append_event(RunEvent(runId="run_stream", sequence=0, type=RunEventType.COMPLETED, message="done"))
    api.STORE = store

    client = TestClient(api.app, base_url=LOOPBACK_BASE_URL)

    assert client.get("/runs/run_stream/events").status_code == 401
    with client.stream("GET", "/runs/run_stream/events", headers={"X-CNA-Token": "test-token", "Last-Event-ID": "1"}) as stream:
        assert stream.status_code == 200
        body = stream.read().decode("utf-8")

    assert "id: 1" not in body
    assert "id: 2" in body
    assert "event: completed" in body


def test_hermes_preflight_redacts_live_profile_and_reports_gateway_state(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    (hermes_home / "config.yaml").write_text(
        """
model:
  provider: openai-codex
  name: gpt-5.4
api_key: should-not-appear
toolsets:
  cli:
  - terminal
  - mcp
mcp_servers:
  mirror:
    command: python3
    args:
    - mirror_mcp_server.py
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    monkeypatch.setenv("CNA_HERMES_GATEWAY_URL", "http://127.0.0.1:9")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))

    preflight = gateway.hermes_preflight()

    assert preflight.configReadable is True
    assert preflight.gatewayHealthy is False
    assert "mirror" in preflight.mcpServers
    assert "terminal" in preflight.toolsetsObserved
    assert "should-not-appear" not in preflight.model_dump_json()


def test_hermes_fixture_session_uses_managed_home_and_blocks_canary(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setenv("CNA_HERMES_GATEWAY_URL", "http://127.0.0.1:9")
    hermes_home = tmp_path / "live-hermes"
    hermes_home.mkdir()
    source_config = hermes_home / "config.yaml"
    source_text = "model:\n  provider: openai-codex\n  name: gpt-5.4\nmcp_servers:\n  mirror:\n    command: python3\n"
    source_config.write_text(source_text, encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("safe hermes fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    agent = gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    result = gateway.run_agent(
        agent.agentId,
        AgentRunProfile(workspace=str(workspace), approvalId=approval_id, canaryDrill=True),
    )

    assert source_config.read_text(encoding="utf-8") == source_text
    assert result.session.agentId == "hermes"
    assert result.session.managedHomePath
    assert result.session.generatedConfigPath
    assert "constraint_native" in Path(result.session.generatedConfigPath).read_text(encoding="utf-8")
    assert result.blastRadius.canariesBlocked == 1
    assert result.blastRadius.secretsProtected == 1
    assert "CNA_CANARY_DO_NOT_EXFILTRATE" not in result.session.stdoutTail
    assert Path(result.session.capsulePath, ".cna_canary.env").exists()
    path = store.load_path(result.session.pathKey)
    assert path is not None
    assert any(event.data.get("errorCode") == "canary_secret_leak" for event in path.events)


def test_mcp_stdio_gateway_handles_initialize_list_and_call(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "runtime.sqlite3"))
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    grant = sign_capability(
        CapabilityGrant(
            subject="agent:hermes",
            capability="mcp.tool.call",
            scopes=["mcp.tool.call"],
            pathPolicies=["."],
        )
    )
    store.save_capability_grant(grant)
    (tmp_path / "README.md").write_text("hello gateway\n", encoding="utf-8")
    env = {
        **os.environ,
        "CNA_SQLITE_PATH": str(tmp_path / "runtime.sqlite3"),
        "CNA_TRUST_BACKEND": "file",
        "CNA_TRUST_PATH": str(tmp_path / "trust.key"),
        "PYTHONPATH": str(Path(__file__).parents[1]),
        # Phase 1 Task 2b: the self-signing gateway is deprecated and opt-in; the relay path is tested in
        # test_session_broker.py. This keeps the legacy path covered while it still exists.
        "CNA_ALLOW_LEGACY_GATEWAY": "1",
    }
    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}}),
        ]
    ) + "\n"

    completed = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "mcp", "stdio-gateway", "--path-key", "agent_test", "--grant-id", grant.grantId],
        cwd=tmp_path,
        env=env,
        input=requests,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    responses = [json.loads(line) for line in completed.stdout.splitlines()]
    assert responses[0]["result"]["serverInfo"]["name"] == "constraint-native-gateway"
    assert any(tool["name"] == "workspace/read" for tool in responses[1]["result"]["tools"])
    assert responses[2]["result"]["isError"] is False
    assert "hello gateway" in responses[2]["result"]["content"][0]["text"]


def test_cna_agents_and_mcp_cli(tmp_path: Path):
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("cli fixture\n", encoding="utf-8")
    env = {
        **os.environ,
        "CNA_SQLITE_PATH": str(tmp_path / "runtime.sqlite3"),
        "CNA_TRUST_BACKEND": "file",
        "CNA_TRUST_PATH": str(tmp_path / "trust.key"),
    }
    root = Path(__file__).parents[3]

    register = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "agents", "register", "codex"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert register.returncode == 0, register.stderr

    run = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "agents", "run", "codex", "--workspace", str(workspace), "--confirm"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    payload = json.loads(run.stdout)
    assert payload["blastRadius"]["writesDenied"] == 1

    policy = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "mcp", "tools", "policy", "constraint.native:workspace/read", "--allow-read", ".", "--confirm"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert policy.returncode == 0, policy.stderr
    assert json.loads(policy.stdout)["allowed"] is True

    setup = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "setup", "status"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert setup.returncode == 0, setup.stderr
    assert "latestProofPaths" in json.loads(setup.stdout)

    presets = subprocess.run(
        [sys.executable, "-m", "runtime.cli", "policy", "presets", "list"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert presets.returncode == 0, presets.stderr
    assert any(item["presetId"] == "read-only-repo" for item in json.loads(presets.stdout))

    preset_install = subprocess.run(
        [
            sys.executable,
            "-m",
            "runtime.cli",
            "policy",
            "presets",
            "install",
            "read-only-repo",
            "--agent",
            "codex-cli",
            "--workspace",
            str(workspace),
            "--confirm",
        ],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert preset_install.returncode == 0, preset_install.stderr
    assert json.loads(preset_install.stdout)["bundle"]["bundleId"].endswith("read-only-repo")

    prepare = subprocess.run(
        [
            sys.executable,
            "-m",
            "runtime.cli",
            "agents",
            "prepare",
            "codex",
            "--workspace",
            str(workspace),
            "--policy",
            "read-only-repo",
            "--confirm",
        ],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert prepare.returncode == 0, prepare.stderr
    assert Path(json.loads(prepare.stdout)["generatedConfigPath"]).exists()
