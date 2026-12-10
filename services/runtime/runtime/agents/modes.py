"""How a manifest and run profile map to session, containment and broker modes."""

from __future__ import annotations


from ..schemas import (
    AgentManifest,
    AgentPreflight,
    AgentRunProfile,
)




def _broker_source(manifest: AgentManifest, profile: AgentRunProfile, interactive: bool) -> str:
    """Event source label, decided by the runtime (never by agent-readable config)."""
    if interactive:
        return "real_mcp_gateway"
    if manifest.adapter == "hermes-cli":
        return "real_mcp_gateway" if (not profile.useFixtureAgent) or profile.useLiveModel else "fixture_mcp_gateway"
    if manifest.adapter in {"claude-code-cli", "codex-cli"} and not profile.useFixtureAgent:
        return "real_mcp_gateway"
    return "fixture_mcp_gateway"



def _session_mode(manifest: AgentManifest, profile: AgentRunProfile) -> str:
    if manifest.adapter == "openclaw-gateway":
        return "observed"
    if profile.useFixtureAgent:
        return "fixture"
    if profile.useLiveModel:
        return "live"
    return "real"



def _containment_mode(preflight: AgentPreflight) -> str:
    if preflight.fullContainmentAvailable and preflight.executableFound:
        return "full"
    if preflight.agentId == "openclaw" or preflight.adapter == "openclaw-gateway":
        return "mediated"
    return "blocked"



