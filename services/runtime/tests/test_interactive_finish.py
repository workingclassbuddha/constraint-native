"""An interactive session is finished exactly once, and its signed finish report matches how it was contained.

Found while building the red-team harness (Phase 3):
- When an agent exits, the output reader finishes the session; a later stop (or a concurrent one) ran the finish
  code again, signing a second containment report and a second shutdown event into the proof.
- The finish report always said "policy-only" with no OS sandbox, even for sessions the macOS sandbox wrapped.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

from runtime.agents import AgentGateway
from runtime.schemas import AgentRegisterRequest, AgentStatus, InteractiveAgentStartRequest
from runtime.storage import RunStore
from tests.sandbox_modes import sandbox_off, stand_in_sandbox


def _start(tmp_path: Path, script: str):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / "README.md").write_text("finish fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=repo)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="finisher", name="Finisher", executable=sys.executable, arguments=["-c", script], adapter="process-pty"))
    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    return gateway, store, result.session.sessionId


def _wait_finished(gateway: AgentGateway, session_id: str) -> None:
    for _ in range(200):
        if gateway.get_session(session_id).status != AgentStatus.RUNNING:
            return
        time.sleep(0.05)
    raise AssertionError("session never finished")


def _actions(store: RunStore, gateway: AgentGateway, session_id: str) -> list[str]:
    return [event.action for event in store.list_path_events(gateway.get_session(session_id).pathKey)]


def test_stopping_an_already_finished_session_signs_nothing_new(tmp_path: Path, monkeypatch):
    sandbox_off(monkeypatch)
    gateway, store, session_id = _start(tmp_path, "print('bye')")
    _wait_finished(gateway, session_id)
    time.sleep(0.2)
    before = _actions(store, gateway, session_id)

    gateway.stop_interactive_session(session_id)
    gateway.interactive_session_result(session_id)

    after = _actions(store, gateway, session_id)
    assert after == before
    assert after.count("interactive:shutdown") == 1
    assert after.count("interactive:containment:report") == 1


def test_concurrent_stops_finish_the_session_once(tmp_path: Path, monkeypatch):
    sandbox_off(monkeypatch)
    gateway, store, session_id = _start(tmp_path, "import time; time.sleep(30)")
    threads = [threading.Thread(target=gateway.stop_interactive_session, args=(session_id,)) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    time.sleep(0.3)

    actions = _actions(store, gateway, session_id)
    assert actions.count("interactive:shutdown") == 1
    assert actions.count("interactive:containment:report") == 1


@pytest.mark.parametrize(
    ("sandbox_mode", "mode", "enforced", "read_containment"),
    [("off", "policy-only", False, "policy-only"), ("macos", "macos-sandbox", True, "home-and-repo-denied")],
)
def test_finish_report_matches_how_the_session_was_contained(tmp_path: Path, monkeypatch, sandbox_mode: str, mode: str, enforced: bool, read_containment: str):
    if sandbox_mode == "off":
        sandbox_off(monkeypatch)
    else:
        stand_in_sandbox(tmp_path, monkeypatch)
    gateway, store, session_id = _start(tmp_path, "print('done')")
    _wait_finished(gateway, session_id)

    session = gateway.get_session(session_id)
    report = session.containmentReport
    assert report is not None
    assert (report.mode, report.enforced, report.readContainment) == (mode, enforced, read_containment)
    signed = [event for event in store.list_path_events(session.pathKey) if event.action == "interactive:containment:report"][0]
    assert signed.data["mode"] == mode and signed.data["enforced"] is enforced
    # No allowlist is configured, so direct network access is open either way, and the report must say so.
    assert report.networkAllowed is True
    if sandbox_mode == "macos":
        assert "no OS sandbox" not in report.reason


def test_session_finishes_when_output_closes_before_process_exits(tmp_path: Path, monkeypatch):
    sandbox_off(monkeypatch)
    gateway, store, session_id = _start(
        tmp_path,
        "import os, time; os.close(0); os.close(1); os.close(2); time.sleep(0.5)",
    )
    _wait_finished(gateway, session_id)

    session = gateway.get_session(session_id)
    assert session.status == AgentStatus.COMPLETED
    assert session.exitCode == 0
    actions = _actions(store, gateway, session_id)
    assert actions.count("interactive:shutdown") == 1
    assert actions.count("interactive:containment:report") == 1
