"""Phase 1 Task 4: containment reports must not overstate what was enforced.

Threat T-C5; claim C-W5. ``enforced`` means an OS sandbox was applied (same rule as sandbox.py).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from runtime.agents import AgentGateway
from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
from runtime.storage import RunStore
from tests.sandbox_modes import sandbox_off


def _gateway(tmp_path: Path, monkeypatch) -> tuple[AgentGateway, RunStore, Path]:
    # These assertions exercise policy-only containment on every host.
    sandbox_off(monkeypatch)
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("honesty fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    return AgentGateway(store=store, workspace_root=tmp_path), store, workspace


def _register_quick_agent(gateway: AgentGateway) -> str:
    agent = gateway.register_agent(
        AgentRegisterRequest(
            kind="generic",
            agentId="quick-agent",
            name="Quick Agent",
            executable=sys.executable,
            arguments=["-c", "print('done')"],
            adapter="process-pty",
        )
    )
    return agent.agentId


def test_policy_only_interactive_session_is_not_reported_as_enforced(tmp_path: Path, monkeypatch):
    gateway, store, workspace = _gateway(tmp_path, monkeypatch)
    agent_id = _register_quick_agent(gateway)

    result = gateway.start_interactive_session(agent_id, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    for _ in range(100):
        session = gateway.interactive_session_result(result.session.sessionId).session
        if session.containmentReport is not None:
            break
        time.sleep(0.05)
    else:
        session = gateway.stop_interactive_session(result.session.sessionId).session

    report = session.containmentReport
    assert report is not None
    assert report.mode == "policy-only"
    assert report.enforced is False
    assert "no OS sandbox" in report.reason

    path = store.load_path(session.pathKey)
    assert path is not None
    containment = [event for event in path.events if event.action == "interactive:containment:report"]
    assert containment and containment[-1].data["enforced"] is False


def test_attached_terminal_banner_does_not_overstate_containment(tmp_path: Path, monkeypatch, capsys):
    gateway, _store, workspace = _gateway(tmp_path, monkeypatch)
    agent_id = _register_quick_agent(gateway)

    gateway.run_attached_interactive_session(agent_id, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="terminal"))

    banner = capsys.readouterr().out
    assert "Tool and workspace access go through Constraint Native." not in banner
    assert "MCP tools go through the Constraint Native gateway" in banner
    assert "no OS sandbox" in banner


def test_attached_terminal_banner_reports_the_macos_sandbox_when_applied(tmp_path: Path, monkeypatch, capsys):
    # The banner said "no OS sandbox ... (policy-only)" even for sessions the macOS sandbox wrapped
    # (seen on the first live Claude Code run from the installed app, 2026-11-27).
    from tests.sandbox_modes import stand_in_sandbox

    gateway, _store, workspace = _gateway(tmp_path, monkeypatch)
    stand_in_sandbox(tmp_path, monkeypatch)
    agent_id = _register_quick_agent(gateway)

    session = gateway.run_attached_interactive_session(agent_id, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="terminal"))

    banner = capsys.readouterr().out
    assert session.containment is not None and session.containment.osSandbox == "macos-sandbox"
    assert "no OS sandbox" not in banner
    assert "macOS sandbox" in banner
    assert "network" in banner.lower()
