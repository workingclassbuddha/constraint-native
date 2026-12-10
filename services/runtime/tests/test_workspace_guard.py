"""Refuse to use the home folder, anything containing it, or the runtime's state as an agent workspace.

`constraint-native launch <agent>` defaults the workspace to the folder you're in. Run from `~`, that copied the
whole home folder (~/.ssh, keychains, ...) into the capsule, which the agent may read even under the macOS
sandbox. Found 2026-11-27 when Matt ran the launcher from his home folder.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from runtime.agents import AgentGateway, AgentGatewayError
from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
from runtime.storage import RunStore
from tests.sandbox_modes import sandbox_off


@pytest.fixture()
def world(tmp_path: Path, monkeypatch):
    sandbox_off(monkeypatch)
    home = tmp_path / "home"
    project = home / "projects" / "app"
    project.mkdir(parents=True)
    (project / "README.md").write_text("project\n", encoding="utf-8")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text("secret\n", encoding="utf-8")
    state = tmp_path / "state"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CNA_STATE_DIR", str(state))
    gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=project)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="guarded", name="Guarded", executable=sys.executable, arguments=["-c", "print('hi')"], adapter="process-pty"))
    return gateway, agent, home, project, state


def _start(gateway: AgentGateway, agent, workspace: Path):
    return gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False, launchedFrom="app"))


def test_the_home_folder_is_refused(world):
    gateway, agent, home, _project, _state = world
    with pytest.raises(AgentGatewayError, match="home folder"):
        _start(gateway, agent, home)


def test_a_folder_containing_the_home_folder_is_refused(world):
    gateway, agent, home, _project, _state = world
    with pytest.raises(AgentGatewayError, match="home folder"):
        _start(gateway, agent, home.parent)


def test_a_workspace_containing_the_runtime_state_is_refused(world, monkeypatch):
    gateway, agent, _home, project, _state = world
    monkeypatch.setenv("CNA_STATE_DIR", str(project / ".state"))
    with pytest.raises(AgentGatewayError, match="runtime.s state folder"):
        _start(gateway, agent, project)


def test_a_project_inside_the_home_folder_is_fine(world):
    gateway, agent, _home, project, _state = world
    result = _start(gateway, agent, project)
    gateway.stop_interactive_session(result.session.sessionId)
    assert result.session.capsulePath
