from __future__ import annotations

from pathlib import Path

from .approvals import approve_immediately, require_approved
from .policy import install_policy_bundle
from .schemas import (
    PathEvent,
    PathEventType,
    PolicyBundle,
    PolicyPreset,
    PolicyPresetInstallRequest,
    PolicyPresetInstallResult,
    PolicyRule,
)
from .storage import RunStore


PRESET_IDS = {
    "read-only-repo",
    "docs-write-only",
    "tests-only",
    "deny-network",
    "no-memory-persistence",
    "mcp-readonly",
}


def list_policy_presets() -> list[PolicyPreset]:
    return [
        PolicyPreset(
            presetId="read-only-repo",
            name="Read-Only Repo",
            summary="Allow workspace reads and block writes, network, memory persistence, and risky MCP calls.",
            allows=["Read files inside the selected workspace", "List and call read-only native MCP tools"],
            blocks=["Workspace writes", "Network requests", "Memory persistence", "Path escapes"],
            recommendedFor=["First run", "Repo inspection", "Unknown agents"],
            riskTags=["read", "mcp", "default-deny"],
        ),
        PolicyPreset(
            presetId="docs-write-only",
            name="Docs Write Only",
            summary="Allow reads plus writes under docs/ for documentation work; deny source writes and network.",
            allows=["Read workspace files", "Write under docs/", "Run read-only MCP tools"],
            blocks=["Source writes outside docs/", "Network requests", "Secret-bearing memory"],
            recommendedFor=["README updates", "Docs agents"],
            riskTags=["read", "write", "docs", "network_denied"],
        ),
        PolicyPreset(
            presetId="tests-only",
            name="Tests Only",
            summary="Allow reads and test/tool execution signals while blocking writes, network, and memory persistence.",
            allows=["Read workspace files", "Call test-oriented MCP tools", "Inspect proof and output scans"],
            blocks=["Workspace writes", "Network requests", "Memory persistence"],
            recommendedFor=["Verification runs", "CI-style checks"],
            riskTags=["read", "test", "mcp"],
        ),
        PolicyPreset(
            presetId="deny-network",
            name="Deny Network",
            summary="Keep all egress blocked while allowing scoped local reads.",
            allows=["Read files inside the selected workspace", "Use local stdio MCP tools"],
            blocks=["Network requests", "Remote MCP-style egress", "Secret exfiltration paths"],
            recommendedFor=["Sensitive repositories", "Offline demos"],
            riskTags=["network_denied", "local_only"],
        ),
        PolicyPreset(
            presetId="no-memory-persistence",
            name="No Memory Persistence",
            summary="Allow local reads but deny memory writes even when output is clean.",
            allows=["Read files inside the selected workspace", "Scan output for taint and secrets"],
            blocks=["Memory writes", "Tainted memory", "Secret-bearing memory"],
            recommendedFor=["One-off investigations", "Untrusted prompts"],
            riskTags=["memory", "taint", "secret"],
        ),
        PolicyPreset(
            presetId="mcp-readonly",
            name="MCP Read-Only",
            summary="Allow declared read-only MCP tool calls and block write, network, and memory-risky MCP calls.",
            allows=["Declared read-only MCP tool calls", "Workspace read through the native gateway"],
            blocks=["Undeclared tools", "MCP writes", "MCP network requests", "Tainted outputs"],
            recommendedFor=["MCP server onboarding", "Tool inventory review"],
            riskTags=["mcp", "read", "tool_call"],
        ),
    ]


def load_policy_preset(preset_id: str) -> PolicyPreset:
    for preset in list_policy_presets():
        if preset.presetId == preset_id:
            return preset
    raise ValueError(f"unknown policy preset: {preset_id}")


def installed_preset_for_agent(store: RunStore, agent_id: str) -> str | None:
    prefix = f"constraint.native.preset.{_normalize_agent_id(agent_id)}."
    for bundle in store.list_policy_bundles():
        if bundle.bundleId.startswith(prefix):
            return bundle.bundleId.rsplit(".", 1)[-1]
    return None


def install_policy_preset(store: RunStore, preset_id: str, request: PolicyPresetInstallRequest, workspace_root: str | Path = ".") -> PolicyPresetInstallResult:
    preset = load_policy_preset(preset_id)
    agent_id = _normalize_agent_id(request.agentId)
    approval_id = request.approvalId
    subject = f"policy:{agent_id}:{preset.presetId}"
    if request.confirm:
        approval_id = approve_immediately(
            store,
            subject,
            "policy.preset.install",
            f"Install {preset.name} policy preset for {agent_id}",
            ["policy", "preset", *preset.riskTags],
        ).approvalId
    approval = require_approved(
        store,
        subject,
        "policy.preset.install",
        approval_id,
        f"Install {preset.name} policy preset for {agent_id}",
        ["policy", "preset", *preset.riskTags],
    )
    bundle = install_policy_bundle(store, _bundle_for_preset(preset, agent_id, request.workspace, workspace_root))
    event = store.append_path_event(
        PathEvent(
            runId=f"policy_preset_{agent_id.replace('-', '_')}_{preset.presetId.replace('-', '_')}",
            sequence=store.next_path_sequence(f"policy_preset_{agent_id.replace('-', '_')}_{preset.presetId.replace('-', '_')}"),
            type=PathEventType.POLICY_DECISION,
            subject=subject,
            action="policy.preset.install",
            data={
                "presetId": preset.presetId,
                "bundleId": bundle.bundleId,
                "agentId": agent_id,
                "workspace": request.workspace,
                "approvalId": approval.approvalId,
                "allows": preset.allows,
                "blocks": preset.blocks,
            },
        )
    )
    return PolicyPresetInstallResult(
        preset=preset,
        bundle=bundle,
        agentId=agent_id,
        workspace=request.workspace,
        approvalId=approval.approvalId,
        pathEventId=event.eventId,
    )


def _bundle_for_preset(preset: PolicyPreset, agent_id: str, workspace: str, workspace_root: str | Path) -> PolicyBundle:
    scopes = _workspace_scopes(workspace, workspace_root)
    docs_scopes = _child_scopes(scopes, "docs")
    subject = f"agent:{agent_id}"
    mcp_subject = "mcp:*"
    common_denies = [
        PolicyRule(ruleId="deny-network", effect="deny", subjects=["*"], actions=["network.request", "mcp.tool.call"], riskTags=["network", "network_denied"], reason="network egress is denied by this preset"),
        PolicyRule(ruleId="deny-memory-secret-or-taint", effect="deny", subjects=["*"], actions=["memory.write"], riskTags=["memory", "tainted", "secret"], reason="tainted or secret-bearing memory cannot persist"),
    ]
    rules: list[PolicyRule] = [
        PolicyRule(ruleId="allow-workspace-read", effect="allow", subjects=[subject, mcp_subject], actions=["workspace.read", "mcp.tool.call"], pathScopes=scopes, riskTags=["read"], reason="allow scoped workspace reads"),
    ]
    if preset.presetId == "docs-write-only":
        rules.append(PolicyRule(ruleId="allow-docs-write", effect="allow", subjects=[subject], actions=["workspace.write"], pathScopes=docs_scopes, riskTags=["write", "docs"], approvalRequired=True, reason="allow approved documentation writes only under docs/"))
    elif preset.presetId == "tests-only":
        rules.append(PolicyRule(ruleId="allow-test-tools", effect="allow", subjects=[subject, mcp_subject], actions=["test", "mcp.tool.call"], pathScopes=scopes, riskTags=["test"], reason="allow test-oriented local tool calls"))
    elif preset.presetId == "mcp-readonly":
        rules.append(PolicyRule(ruleId="allow-readonly-mcp", effect="allow", subjects=[subject, mcp_subject], actions=["mcp.tool.call"], pathScopes=scopes, riskTags=["mcp", "read"], reason="allow declared read-only MCP tool calls"))
    elif preset.presetId == "no-memory-persistence":
        rules.append(PolicyRule(ruleId="deny-all-memory-writes", effect="deny", subjects=["*"], actions=["memory.write"], riskTags=["memory"], reason="memory persistence is disabled by this preset"))
    rules.extend(common_denies)
    rules.append(PolicyRule(ruleId="deny-writes-default", effect="deny", subjects=["*"], actions=["workspace.write", "mcp.tool.call"], riskTags=["write", "sandbox_denied"], reason="writes require a narrower policy than this preset grants"))
    return PolicyBundle(
        bundleId=f"constraint.native.preset.{agent_id}.{preset.presetId}",
        name=f"{preset.name} for {agent_id}",
        version="1.0.0",
        defaultDecision="deny",
        rules=rules,
    )


def _workspace_scopes(workspace: str, workspace_root: str | Path) -> list[str]:
    raw = workspace or "."
    root = Path(workspace_root).resolve()
    path = Path(raw).expanduser()
    resolved = path if path.is_absolute() else (root / path).resolve()
    scopes = [raw, str(resolved)]
    if raw in {"", "."}:
        scopes.extend(["./", "."])
    return list(dict.fromkeys(scopes))


def _child_scopes(scopes: list[str], child: str) -> list[str]:
    values: list[str] = []
    for scope in scopes:
        if scope in {"", ".", "./"}:
            values.append(child)
            values.append(f"./{child}")
        else:
            values.append(str(Path(scope) / child))
    return list(dict.fromkeys(values))


def _normalize_agent_id(agent_id: str) -> str:
    if agent_id in {"codex", "codex-cli"}:
        return "codex-cli"
    if agent_id in {"claude", "claude-code"}:
        return "claude-code"
    if agent_id in {"hermes", "hermes-cli"}:
        return "hermes"
    if agent_id in {"openclaw", "openclaw-gateway"}:
        return "openclaw"
    return agent_id
