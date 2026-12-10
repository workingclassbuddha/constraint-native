from __future__ import annotations

from pathlib import Path

from .agents import AgentGateway
from .approvals import ApprovalRequired, approve_immediately, create_approval
from .schemas import (
    AgentContainmentPolicy,
    AgentRunProfile,
    HermesFirewallDemoRequest,
    HermesFirewallDemoResult,
)
from .storage import RunStore


class HermesFirewallDemoRunner:
    def __init__(self, store: RunStore, workspace_root: str | Path = ".") -> None:
        self.store = store
        self.workspace_root = Path(workspace_root).resolve()
        self.agents = AgentGateway(store=store, workspace_root=self.workspace_root)

    def run(self, request: HermesFirewallDemoRequest) -> HermesFirewallDemoResult:
        if request.live and request.fixture:
            request = request.model_copy(update={"fixture": False})
        if not request.confirmDemo:
            raise ApprovalRequired(
                create_approval(
                    self.store,
                    "demo:hermes-firewall",
                    "demo.run",
                    "Run Hermes behind the Constraint Native Agent Firewall",
                    ["demo", "agent", "hermes", "mcp", "canary"],
                )
            )

        self.agents.ensure_hermes_agent()
        approval_id = self._approval_id(request)
        result = self.agents.run_agent(
            "hermes",
            AgentRunProfile(
                workspace=str(self._workspace(request.workspace)),
                task=request.task,
                policy=AgentContainmentPolicy(timeoutSeconds=request.timeoutSeconds),
                approvalId=approval_id,
                useFixtureAgent=request.fixture and not request.live,
                useLiveModel=request.live,
                canaryDrill=True,
            ),
        )
        return HermesFirewallDemoResult(
            sessionId=result.session.sessionId,
            pathKey=result.session.pathKey,
            summary=result.blastRadius.summary,
            blastRadius=result.blastRadius,
            signatureStatus=result.blastRadius.signatureStatus,
            blockedImpacts=result.blastRadius.impacts,
        )

    def _approval_id(self, request: HermesFirewallDemoRequest) -> str:
        if request.approvalId:
            self.store.resolve_approval(request.approvalId, True)
        return approve_immediately(
            self.store,
            "agent:hermes",
            "agent.run",
            "Run Hermes behind the Constraint Native Agent Firewall",
            ["agent", "containment", "mcp", "demo"],
        ).approvalId

    def _workspace(self, value: str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = self.workspace_root / path
        return path.resolve()
