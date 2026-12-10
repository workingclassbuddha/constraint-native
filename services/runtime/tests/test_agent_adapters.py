"""Characterization tests for the agent adapter interface (Phase 3 Task 2).

The expected values are exactly what the `if adapter == ...` branches produced before the refactor, so the
interface can't drift from the verified flags (Claude Code 2.1.332, Hermes v0.22.5, Codex --sandbox modes).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from runtime import agent_sandbox
from runtime.agents.adapters import ADAPTERS, LaunchContext, adapter_for
from runtime.agents.errors import AgentGatewayError
from runtime.schemas import AgentManifest


def _manifest(adapter: str, agent_id: str = "agent", arguments: list[str] | None = None) -> AgentManifest:
    fields = {"agentId": agent_id, "name": "Agent", "executable": "/bin/agent", "adapter": adapter, "arguments": arguments or []}
    if adapter in ADAPTERS:
        return AgentManifest(**fields)
    return AgentManifest.model_construct(**fields)  # an adapter name the schema doesn't know yet


def _context(adapter: str, managed_config: Path | None = None, outer_sandbox: bool = False, **manifest) -> LaunchContext:
    return LaunchContext("/bin/agent", _manifest(adapter, **manifest), Path("/capsule"), managed_config, outer_sandbox)


def test_hermes_runs_chat_without_yolo_or_hooks():
    assert adapter_for("hermes-cli").interactive_command(_context("hermes-cli")) == ["/bin/agent", "chat", "--source", "constraint-native"]


def test_codex_is_read_only_unless_nested_inside_our_sandbox_without_support(monkeypatch):
    codex = adapter_for("codex-cli")
    assert codex.interactive_command(_context("codex-cli")) == ["/bin/agent", "--sandbox", "read-only", "-C", "/capsule"]

    monkeypatch.setattr(agent_sandbox, "nested_sandbox_supported", lambda: True)
    assert codex.interactive_command(_context("codex-cli", outer_sandbox=True))[2] == "read-only"

    monkeypatch.setattr(agent_sandbox, "nested_sandbox_supported", lambda: False)
    assert codex.interactive_command(_context("codex-cli", outer_sandbox=True))[2] == "danger-full-access"


def test_claude_is_bare_with_only_the_managed_mcp_config_and_no_builtin_tools():
    command = adapter_for("claude-code-cli").interactive_command(_context("claude-code-cli", managed_config=Path("/cfg/mcp.json")))
    assert command == ["/bin/agent", "--bare", "--mcp-config", "/cfg/mcp.json", "--strict-mcp-config", "--tools", ""]
    with pytest.raises(AgentGatewayError, match="Claude Code managed MCP config was not generated"):
        adapter_for("claude-code-cli").interactive_command(_context("claude-code-cli"))


def test_process_adapter_runs_the_program_with_its_arguments():
    assert adapter_for("process-pty").interactive_command(_context("process-pty", arguments=["--flag", "x"])) == ["/bin/agent", "--flag", "x"]


@pytest.mark.parametrize("name", ["openclaw-gateway", "fixture", "something-new"])
def test_adapters_without_an_interactive_launch_say_so(name: str):
    with pytest.raises(AgentGatewayError, match=f"interactive adapter is not supported: {name}"):
        adapter_for(name).interactive_command(_context(name))


@pytest.mark.parametrize(
    ("name", "flag", "label"),
    [("hermes-cli", "CNA_ENABLE_LIVE_HERMES", "Hermes"), ("codex-cli", "CNA_ENABLE_LIVE_CODEX", "Codex"), ("claude-code-cli", "CNA_ENABLE_LIVE_CLAUDE", "Claude")],
)
def test_live_sessions_need_their_flag(monkeypatch, name: str, flag: str, label: str):
    monkeypatch.delenv(flag, raising=False)
    with pytest.raises(AgentGatewayError, match=f"interactive {label} sessions require {flag}=1"):
        adapter_for(name).require_live_flag(_manifest(name))
    monkeypatch.setenv(flag, "1")
    adapter_for(name).require_live_flag(_manifest(name))


def test_openclaw_as_a_process_needs_its_flag_but_other_processes_dont(monkeypatch):
    monkeypatch.delenv("CNA_ENABLE_LIVE_OPENCLAW", raising=False)
    with pytest.raises(AgentGatewayError, match="interactive OpenClaw sessions require CNA_ENABLE_LIVE_OPENCLAW=1"):
        adapter_for("process-pty").require_live_flag(_manifest("process-pty", agent_id="openclaw"))
    adapter_for("process-pty").require_live_flag(_manifest("process-pty", agent_id="my-tool"))


def test_home_variables_per_adapter():
    home = Path("/managed")
    assert adapter_for("codex-cli").home_env(home) == {"CODEX_HOME": "/managed"}
    assert adapter_for("hermes-cli").home_env(home) == {"HERMES_HOME": "/managed", "HOME": "/managed"}
    assert adapter_for("claude-code-cli").home_env(home) == {"HOME": "/managed"}
    assert adapter_for("process-pty").home_env(home) == {"HOME": "/managed"}


def test_only_claude_gets_its_own_credential(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    assert adapter_for("claude-code-cli").agent_credentials() == {"ANTHROPIC_API_KEY": "sk-ant-test"}
    for name in ADAPTERS:
        if name != "claude-code-cli":
            assert adapter_for(name).agent_credentials() == {}
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    assert adapter_for("claude-code-cli").agent_credentials() == {}


def test_preflight_facts_and_kinds_match_the_old_tables():
    assert {name for name, adapter in ADAPTERS.items() if adapter.managed_config_supported} == {"codex-cli", "claude-code-cli", "hermes-cli"}
    assert {name for name, adapter in ADAPTERS.items() if adapter.full_containment_available} == {"codex-cli", "claude-code-cli", "hermes-cli", "process-pty"}
    assert {name for name, adapter in ADAPTERS.items() if adapter.uses_managed_mcp_gateway} == {"hermes-cli", "claude-code-cli", "codex-cli"}
    kinds = {name: adapter_for(name).kind for name in ["hermes-cli", "claude-code-cli", "codex-cli", "openclaw-gateway", "fixture", "process-pty", "unknown"]}
    assert kinds == {"hermes-cli": "hermes", "claude-code-cli": "claude-code", "codex-cli": "codex-cli", "openclaw-gateway": "openclaw", "fixture": "fixture", "process-pty": "generic", "unknown": "generic"}


def test_containment_comes_from_the_shared_capability_table():
    from runtime.containment import adapter_containment

    for name in [*ADAPTERS, "unknown"]:
        assert adapter_for(name).containment() == adapter_containment(name)
        assert adapter_for(name).containment(interactive=False) == adapter_containment(name, interactive=False)
