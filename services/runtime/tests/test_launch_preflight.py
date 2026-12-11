"""What a person sees when ``constraint-native launch`` can't start, run as they'd run it.

Before, ``launch claude`` without ``ANTHROPIC_API_KEY`` built a capsule and started Claude Code, which then couldn't
sign in; every launch error was a JSON blob with a machine code in front; and a mistyped agent name said only
"agent not found". The launch now checks the workspace and the Claude key before anything is created, prints plain
messages (``--json`` keeps the old shape), and suggests the closest agent name.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from runtime.agents import AgentGateway
from runtime.schemas import AgentRegisterRequest, AgentStatus, InteractiveAgentStartRequest
from runtime.storage import RunStore


@pytest.fixture()
def home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    project = home / "project"
    project.mkdir(parents=True)
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    return home


def _launch(tmp_path: Path, home: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    base = {key: value for key, value in os.environ.items() if not key.startswith("CNA_") and key != "ANTHROPIC_API_KEY"}
    runtime_src = str(Path(__file__).parents[1])
    base |= {
        "PYTHONPATH": runtime_src,
        "HOME": str(home),
        "CNA_SQLITE_PATH": str(tmp_path / "runtime.sqlite3"),
        "CNA_STATE_DIR": str(tmp_path / "state"),
        "CNA_TRUST_BACKEND": "file",
        "CNA_TRUST_PATH": str(tmp_path / "trust.key"),
        **(env or {}),
    }
    return subprocess.run(
        [sys.executable, "-m", "runtime.cli", "agents", "launch", *args],
        cwd=home,
        env=base,
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )


def _sessions(tmp_path: Path) -> list:
    return RunStore(tmp_path / "runtime.sqlite3").list_agent_sessions()


def test_claude_without_an_api_key_stops_before_anything_is_created(tmp_path: Path, home: Path):
    result = _launch(tmp_path, home, "claude", "--workspace", str(home / "project"))

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.startswith("constraint-native: ANTHROPIC_API_KEY isn't set.")
    assert "export ANTHROPIC_API_KEY" in result.stderr
    assert _sessions(tmp_path) == []
    assert not (tmp_path / "state" / "sessions").exists()


def test_launching_from_the_home_folder_is_refused_in_plain_words(tmp_path: Path, home: Path):
    result = _launch(tmp_path, home, "claude", "--workspace", str(home))

    assert result.returncode == 1
    assert "it is (or contains) your home folder" in result.stderr
    assert "{" not in result.stderr
    assert _sessions(tmp_path) == []


def test_json_keeps_the_machine_readable_error(tmp_path: Path, home: Path):
    result = _launch(tmp_path, home, "claude", "--workspace", str(home), "--json")

    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["ok"] is False
    assert payload["errorCode"] == "agent_error"
    assert "home folder" in payload["typedError"]


def test_every_link_out_of_the_project_is_listed_without_the_machine_code(tmp_path: Path, home: Path):
    project = home / "project"
    (project / "brain").symlink_to(tmp_path, target_is_directory=True)
    (project / "env-key").symlink_to(tmp_path / "secret")
    (project / "AGENTS.md").symlink_to("README.md")  # inside the project: fine

    result = _launch(tmp_path, home, "claude", "--workspace", str(project))

    assert result.returncode == 1
    assert result.stderr.startswith("constraint-native: 2 symlinks in the workspace point outside it")
    assert f"brain -> {tmp_path}" in result.stderr
    assert "env-key -> " in result.stderr
    assert "AGENTS.md" not in result.stderr
    assert "workspace_symlink_rejected" not in result.stderr
    assert _sessions(tmp_path) == []


def test_a_mistyped_agent_name_gets_a_suggestion(tmp_path: Path, home: Path):
    result = _launch(tmp_path, home, "claud", "--workspace", str(home / "project"))

    assert result.returncode == 1
    assert "agent not found: claud. Did you mean claude?" in result.stderr
    assert "Agents you can launch: claude, codex, hermes, openclaw" in result.stderr


def test_a_missing_agent_program_still_records_a_failed_session_and_says_how_to_fix_it(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("fixture\n", encoding="utf-8")
    gateway = AgentGateway(store=RunStore(tmp_path / "runtime.sqlite3"), workspace_root=tmp_path)
    agent = gateway.register_agent(
        AgentRegisterRequest(kind="generic", agentId="missing", name="Missing Agent", executable="not-a-real-cna-agent", adapter="process-pty")
    )

    with pytest.raises(Exception, match="Install Missing Agent, or register it again with --executable PATH"):
        gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False))

    assert gateway.list_sessions(agent.agentId)[0].status == AgentStatus.FAILED


def test_a_launch_scans_the_workspace_three_times(tmp_path: Path, monkeypatch):
    # Preflight once, then the copy plans and re-checks. Setup doesn't add a fourth scan.
    from runtime import path_safety

    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("fixture\n", encoding="utf-8")
    gateway = AgentGateway(store=RunStore(tmp_path / "runtime.sqlite3"), workspace_root=tmp_path)
    agent = gateway.register_agent(
        AgentRegisterRequest(kind="generic", agentId="quiet", name="Quiet Agent", executable=sys.executable, arguments=["-c", "pass"], adapter="process-pty")
    )
    scans = 0
    real_plan = path_safety.plan_copy

    def counting_plan(*args, **kwargs):
        nonlocal scans
        scans += 1
        return real_plan(*args, **kwargs)

    monkeypatch.setattr(path_safety, "plan_copy", counting_plan)
    monkeypatch.setattr("runtime.agents.sessions.plan_copy", counting_plan)
    started = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=False))
    gateway.stop_interactive_session(started.session.sessionId)

    assert scans == 3
