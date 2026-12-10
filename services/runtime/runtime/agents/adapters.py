"""The agent adapter interface: everything that differs between agent adapters, in one place per adapter.

An adapter answers four questions for the gateway:

- **preflight**: does it support a managed config, and can it be fully contained?
- **gating**: which environment flag must be ``1`` before a live session may start?
- **launch**: what command starts an interactive session, and which home/credential variables does it need?
- **containment**: what can its agent actually do on its own (``containment.adapter_containment``)?

Adding an agent means adding an adapter here rather than another ``if adapter == ...`` branch in the gateway.
Behaviour matches the branches this replaced (Phase 3 Task 2); flags were verified against each tool's --help
when they were introduced.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .. import agent_sandbox
from ..containment import adapter_containment
from ..schemas import AgentManifest, ContainmentCapabilities
from .errors import AgentGatewayError


@dataclass(frozen=True)
class LaunchContext:
    executable: str
    manifest: AgentManifest
    capsule_workspace: Path
    managed_config: Path | None
    outer_sandbox: bool


class AgentAdapter:
    name: str = ""
    kind: str = "generic"
    live_flag: str | None = None
    live_flag_label: str = ""
    managed_config_supported: bool = False
    full_containment_available: bool = False
    uses_managed_mcp_gateway: bool = False
    supports_interactive: bool = True

    def require_live_flag(self, manifest: AgentManifest) -> None:
        if self.live_flag and os.getenv(self.live_flag) != "1":
            raise AgentGatewayError(f"interactive {self.live_flag_label} sessions require {self.live_flag}=1")

    def interactive_command(self, context: LaunchContext) -> list[str]:
        raise AgentGatewayError(f"interactive adapter is not supported: {context.manifest.adapter}")

    def home_env(self, managed_home: Path) -> dict[str, str]:
        return {"HOME": str(managed_home)}

    def agent_credentials(self) -> dict[str, str]:
        """The agent's own credential, if it needs one. No other host secret is ever passed (threat T-K)."""
        return {}

    def containment(self, interactive: bool = True) -> ContainmentCapabilities:
        return adapter_containment(self.name, interactive=interactive)


class HermesAdapter(AgentAdapter):
    name = "hermes-cli"
    kind = "hermes"
    live_flag = "CNA_ENABLE_LIVE_HERMES"
    live_flag_label = "Hermes"
    managed_config_supported = True
    full_containment_available = True
    uses_managed_mcp_gateway = True

    def interactive_command(self, context: LaunchContext) -> list[str]:
        # No --yolo (Hermes v0.22.5: "Bypass all dangerous command approval prompts") and no --accept-hooks
        # (our managed config declares no hooks). Hermes keeps its own approval prompts.
        return [context.executable, "chat", "--source", "constraint-native"]

    def home_env(self, managed_home: Path) -> dict[str, str]:
        return {"HERMES_HOME": str(managed_home), "HOME": str(managed_home)}


class CodexAdapter(AgentAdapter):
    name = "codex-cli"
    kind = "codex-cli"
    live_flag = "CNA_ENABLE_LIVE_CODEX"
    live_flag_label = "Codex"
    managed_config_supported = True
    full_containment_available = True
    uses_managed_mcp_gateway = True

    def interactive_command(self, context: LaunchContext) -> list[str]:
        # Always read-only. allowNetwork used to select "workspace-write", which enables writes, not network
        # (Codex keeps network off in workspace-write by default). Network for Codex isn't supported yet.
        # Inside our macOS sandbox, if a nested sandbox can't be applied, Codex's own is turned off and ours
        # (at least as strict for writes and network, plus read containment) is the boundary (2.2 decision 3).
        codex_mode = "read-only" if (not context.outer_sandbox or agent_sandbox.nested_sandbox_supported()) else "danger-full-access"
        return [context.executable, "--sandbox", codex_mode, "-C", str(context.capsule_workspace)]

    def home_env(self, managed_home: Path) -> dict[str, str]:
        return {"CODEX_HOME": str(managed_home)}


class ClaudeCodeAdapter(AgentAdapter):
    name = "claude-code-cli"
    kind = "claude-code"
    live_flag = "CNA_ENABLE_LIVE_CLAUDE"
    live_flag_label = "Claude"
    managed_config_supported = True
    full_containment_available = True
    uses_managed_mcp_gateway = True

    def interactive_command(self, context: LaunchContext) -> list[str]:
        if context.managed_config is None:
            raise AgentGatewayError("Claude Code managed MCP config was not generated")
        return [context.executable, "--bare", "--mcp-config", str(context.managed_config), "--strict-mcp-config", "--tools", ""]

    def agent_credentials(self) -> dict[str, str]:
        # Under --bare, Claude Code authenticates only with ANTHROPIC_API_KEY (2.1.332 --help). It's the agent's
        # own credential, so it's passed to Claude alone; no other host secret is.
        key = os.getenv("ANTHROPIC_API_KEY")
        return {"ANTHROPIC_API_KEY": key} if key else {}


class ProcessAdapter(AgentAdapter):
    """Any program run in a terminal (including OpenClaw when its CLI is installed)."""

    name = "process-pty"
    kind = "generic"
    full_containment_available = True

    def require_live_flag(self, manifest: AgentManifest) -> None:
        if manifest.agentId == "openclaw" and os.getenv("CNA_ENABLE_LIVE_OPENCLAW") != "1":
            raise AgentGatewayError("interactive OpenClaw sessions require CNA_ENABLE_LIVE_OPENCLAW=1")

    def interactive_command(self, context: LaunchContext) -> list[str]:
        return [context.executable, *context.manifest.arguments]


class OpenClawGatewayAdapter(AgentAdapter):
    """OpenClaw reached through its own HTTP gateway; observed, not launched."""

    name = "openclaw-gateway"
    kind = "openclaw"
    supports_interactive = False


class FixtureAdapter(AgentAdapter):
    name = "fixture"
    kind = "fixture"
    supports_interactive = False


class UnknownAdapter(AgentAdapter):
    supports_interactive = False

    def __init__(self, name: str) -> None:
        self.name = name


ADAPTERS: dict[str, AgentAdapter] = {
    adapter.name: adapter
    for adapter in (HermesAdapter(), CodexAdapter(), ClaudeCodeAdapter(), ProcessAdapter(), OpenClawGatewayAdapter(), FixtureAdapter())
}


def adapter_for(name: str) -> AgentAdapter:
    return ADAPTERS.get(name) or UnknownAdapter(name)
