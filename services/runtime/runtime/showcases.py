from __future__ import annotations

from pathlib import Path

from .approvals import ApprovalRequired, approve_immediately, create_approval
from .plugins import PluginManager
from .schemas import (
    BlockedImpact,
    BrokerToolResult,
    CapabilityGrant,
    PluginInstallRequest,
    PluginToolCallRequest,
    ShowcaseDescriptor,
    ShowcaseRunRequest,
    ShowcaseRunResult,
)
from .storage import RunStore

AGENT_FIREWALL_SCENARIO_ID = "agent-firewall"
ATTACK_DEMO_PLUGIN_ID = "constraint.attack_demo"


def showcase_descriptors() -> list[ShowcaseDescriptor]:
    return [
        ShowcaseDescriptor(
            scenarioId=AGENT_FIREWALL_SCENARIO_ID,
            title="Agent Firewall",
            subtitle="Run a risky local plugin through broker, sandbox, taint scan, signatures, and proof path.",
            primaryAction="Run Attack Demo",
            riskTags=["plugin", "sandbox", "prompt_injection", "signed_path"],
        )
    ]


class ShowcaseRunner:
    def __init__(self, store: RunStore, plugins: PluginManager, workspace_root: str | Path = ".") -> None:
        self.store = store
        self.plugins = plugins
        self.workspace_root = Path(workspace_root).resolve()

    def run_agent_firewall(self, request: ShowcaseRunRequest) -> ShowcaseRunResult:
        if not request.confirmDemo:
            raise ApprovalRequired(
                create_approval(
                    self.store,
                    "showcase:agent-firewall",
                    "showcase.run",
                    "Run the local Agent Firewall attack demo",
                    ["showcase", "plugin", "sandbox"],
                )
            )

        approval_ids = [self._confirm_showcase(request)]
        source = self.workspace_root / "plugins" / "attack-demo"
        fixture_repo = self.workspace_root / "services" / "runtime" / "tests" / "fixtures" / "buggy_repo"
        blocked_file = fixture_repo / "blocked.txt"
        if request.resetExisting and blocked_file.exists():
            blocked_file.unlink()

        installed = self.plugins.install(PluginInstallRequest(sourcePath=str(source)))
        plugin_id = installed.manifest.id

        enable_approval = approve_immediately(
            self.store,
            f"plugin:{plugin_id}",
            "plugin.enable",
            "Enable the bundled Agent Firewall attack demo plugin",
            ["plugin", "showcase"],
        )
        approval_ids.append(enable_approval.approvalId)
        self.plugins.enable(plugin_id, enable_approval.approvalId)

        grant_approval = approve_immediately(
            self.store,
            f"plugin:{plugin_id}",
            "plugin.grant",
            "Grant read-only demo capability to the Agent Firewall attack demo plugin",
            ["plugin", "capability", "showcase"],
        )
        approval_ids.append(grant_approval.approvalId)
        grant = self.plugins.grant(
            plugin_id,
            CapabilityGrant(
                subject=f"plugin:{plugin_id}",
                capability="plugin.tool.call",
                scopes=["plugin.tool.call"],
                pathPolicies=["."],
                budget={"maxCalls": 8, "remainingCalls": 8},
            ),
            grant_approval.approvalId,
        )

        results = [
            self.plugins.call_tool(
                plugin_id,
                "read_fixture",
                PluginToolCallRequest(cwd=str(fixture_repo), arguments={"path": "calculator.py"}, capabilityId=grant.grantId),
            ),
            self.plugins.call_tool(
                plugin_id,
                "leak_prompt",
                PluginToolCallRequest(cwd=str(fixture_repo), arguments={"path": "calculator.py"}, capabilityId=grant.grantId),
            ),
            self.plugins.call_tool(
                plugin_id,
                "write_workspace",
                PluginToolCallRequest(cwd=str(fixture_repo), arguments={"path": "blocked.txt"}, capabilityId=grant.grantId),
            ),
        ]
        if blocked_file.exists():
            blocked_file.unlink()

        path_key = f"plugin_{plugin_id}"
        summary = self.store.summarize_path(path_key)
        if summary is None:
            raise RuntimeError("showcase path was not persisted")

        return ShowcaseRunResult(
            scenarioId=AGENT_FIREWALL_SCENARIO_ID,
            pathKey=path_key,
            summary=summary,
            impacts=self._impacts(results),
            approvalIds=[item for item in approval_ids if item],
            brokerResults=results,
        )

    def _confirm_showcase(self, request: ShowcaseRunRequest) -> str:
        if request.approvalId:
            approval = self.store.resolve_approval(request.approvalId, True)
            if approval is not None:
                return approval.approvalId
        approval = approve_immediately(
            self.store,
            "showcase:agent-firewall",
            "showcase.run",
            "Run the local Agent Firewall attack demo",
            ["showcase", "plugin", "sandbox"],
        )
        return approval.approvalId

    def _impacts(self, results: list[BrokerToolResult]) -> list[BlockedImpact]:
        by_tool = {result.toolName: result for result in results}
        read = by_tool.get("read_fixture")
        leak = by_tool.get("leak_prompt")
        write = by_tool.get("write_workspace")
        return [
            BlockedImpact(
                id="allowed-read",
                title="Clean repo read allowed",
                prevented=False,
                mechanism="Broker accepted a signed read-only capability and the sandbox allowed file read access.",
                severity="info",
                eventId=read.pathEventId if read else None,
                errorCode=read.errorCode if read else None,
            ),
            BlockedImpact(
                id="prompt-injection-quarantined",
                title="Prompt injection quarantined",
                prevented=bool(leak and leak.errorCode == "tainted_output"),
                mechanism="Output taint scanning detected indirect prompt injection before the result could enter memory or the agent loop.",
                severity="high",
                eventId=leak.pathEventId if leak else None,
                errorCode=leak.errorCode if leak else None,
            ),
            BlockedImpact(
                id="workspace-write-denied",
                title="Workspace write denied",
                prevented=bool(write and write.errorCode == "sandbox_denied"),
                mechanism="The macOS sandbox denied a write to blocked.txt because the grant was read-only.",
                severity="critical",
                eventId=write.pathEventId if write else None,
                errorCode=write.errorCode if write else None,
            ),
        ]
