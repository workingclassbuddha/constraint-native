"""Phase 2.1: each session says exactly what was contained, per adapter, and never more than was verified.

Threat T-C5 (overstating), T-C1/T-C2 (native tools); claims C-W1, C-W7, C-W8, C-W9.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from runtime.agents import AgentGateway
from runtime.containment import adapter_containment
from runtime.schemas import AgentContainmentPolicy, AgentRegisterRequest, AgentRunProfile, InteractiveAgentStartRequest
from runtime.storage import RunStore

from tests.sandbox_modes import sandbox_off, stand_in_sandbox


@pytest.fixture()
def gateway(tmp_path: Path, monkeypatch) -> AgentGateway:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "README.md").write_text("adapter fixture\n", encoding="utf-8")
    return AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=tmp_path)


def test_claude_code_built_in_tools_are_disabled_and_say_why():
    c = adapter_containment("claude-code-cli")

    assert c.nativeTools == "disabled"
    assert c.nativeToolsGoverned is True
    assert c.fsRead == "gateway-only"
    assert c.fsWrite == "none"
    assert any("--tools" in note for note in c.basis)


def test_codex_reads_are_reported_as_unrestricted():
    c = adapter_containment("codex-cli")

    assert c.nativeTools == "sandboxed-by-agent"
    assert c.nativeToolsGoverned is False
    assert c.fsRead == "unrestricted"
    assert c.fsWrite == "agent-sandbox-blocked"


def test_hermes_is_unknown_until_verified():
    c = adapter_containment("hermes-cli")

    assert c.nativeToolsGoverned is None
    assert c.nativeTools == "unknown"
    assert any("not yet verified" in note for note in c.basis)


def test_arbitrary_processes_are_ungoverned():
    c = adapter_containment("process-pty")

    assert c.nativeToolsGoverned is False
    assert c.fsRead == "unrestricted" and c.fsWrite == "unrestricted" and c.network == "unrestricted"


@pytest.mark.parametrize(
    ("sandbox_mode", "os_sandbox", "fs_read", "fs_write"),
    [
        ("off", "none", "unrestricted", "unrestricted"),
        ("macos", "macos-sandbox", "capsule-and-system", "capsule-only"),
    ],
)
def test_interactive_session_records_its_containment(gateway: AgentGateway, tmp_path: Path, monkeypatch, sandbox_mode: str, os_sandbox: str, fs_read: str, fs_write: str):
    # The host's sandbox mode is pinned, so each case asserts the same labels on Linux and macOS.
    if sandbox_mode == "off":
        sandbox_off(monkeypatch)
    else:
        stand_in_sandbox(tmp_path, monkeypatch)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print(1)"], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(tmp_path / "repo"), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    for _ in range(200):
        if gateway.interactive_session_result(result.session.sessionId).session.containmentReport is not None:
            break
        time.sleep(0.05)
    stored = gateway.get_session(result.session.sessionId)

    assert stored.containment is not None
    assert stored.containment.nativeToolsGoverned is False
    assert stored.containment.osSandbox == os_sandbox
    assert stored.containment.fsRead == fs_read
    assert stored.containment.fsWrite == fs_write


@pytest.mark.parametrize("agent_id", ["claude-code", "codex", "hermes"])
def test_preflight_reports_containment(gateway: AgentGateway, agent_id: str):
    preflight = gateway.preflight(agent_id)

    assert preflight.containment is not None
    assert preflight.containment.basis


def test_allow_network_no_longer_turns_on_codex_workspace_writes(gateway: AgentGateway, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_ENABLE_LIVE_CODEX", "1")
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex", executable=sys.executable))
    manifest = gateway._manifest_for_agent(agent.agentId)
    profile = AgentRunProfile(workspace=str(tmp_path / "repo"), policy=AgentContainmentPolicy(allowNetwork=True))

    command, _env = gateway._interactive_command_and_env(manifest, profile, tmp_path / "repo", None, None, "agent_x", "grant", {})

    assert command[command.index("--sandbox") + 1] == "read-only"
    assert "workspace-write" not in command
