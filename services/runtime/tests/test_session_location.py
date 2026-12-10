"""Phase 2.2 prerequisite (design decision 4): session folders live in the private state dir, not in the repo.

An agent whose working directory is inside <repo>/.cna can reach the real repository with `cd ../../..`.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from runtime.agents import AgentGateway
from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
from runtime.session_broker import SessionBroker
from runtime.storage import RunStore


def test_capsule_and_managed_homes_live_outside_the_repo(tmp_path: Path, monkeypatch):
    from runtime.state_paths import default_state_dir

    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("location fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=repo)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print(1)"], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    for _ in range(200):
        if gateway.interactive_session_result(result.session.sessionId).session.containmentReport is not None:
            break
        time.sleep(0.05)

    capsule = Path(result.session.capsulePath).resolve()
    assert not capsule.is_relative_to(repo.resolve())
    assert capsule.is_relative_to(default_state_dir().resolve())
    assert (capsule / "README.md").read_text(encoding="utf-8") == "location fixture\n"
    assert not (repo / ".cna" / "agent-sessions").exists()

    broker = SessionBroker(store=store, session_id="s1", path_key="agent_s1", grant_id="g", workspace=capsule, source="real_mcp_gateway", canaries={}).start()
    try:
        home, _config = gateway._prepare_claude_home("s1", broker)
    finally:
        broker.stop()
    assert not home.resolve().is_relative_to(repo.resolve())
    assert home.resolve().is_relative_to(default_state_dir().resolve())


def test_different_repos_get_different_session_roots(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()

    root_a = AgentGateway(store=store, workspace_root=tmp_path / "a")._session_dir("s")
    root_b = AgentGateway(store=store, workspace_root=tmp_path / "b")._session_dir("s")

    assert root_a != root_b
    assert root_a.parent.parent == root_b.parent.parent
