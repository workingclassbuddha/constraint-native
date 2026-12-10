from __future__ import annotations

from .schemas import ApprovalGate, ApprovalRequiredResponse, ApprovalRequest, ApprovalStatus
from .storage import RunStore


class ApprovalRequired(RuntimeError):
    def __init__(self, approval: ApprovalRequest) -> None:
        super().__init__(approval.reason)
        self.approval = approval


def approval_gate(approval: ApprovalRequest) -> ApprovalGate:
    return ApprovalGate(
        approvalId=approval.approvalId,
        subject=approval.proposedAction.target,
        action=str(approval.proposedAction.params.get("action") or approval.proposedAction.kind),
        reason=approval.reason,
        riskTags=approval.riskTags,
        status=approval.status,
        createdAt=approval.createdAt,
    )


def approval_required_response(approval: ApprovalRequest) -> ApprovalRequiredResponse:
    return ApprovalRequiredResponse(approval=approval, gate=approval_gate(approval))


def create_approval(store: RunStore, subject: str, action: str, reason: str, risk_tags: list[str] | None = None) -> ApprovalRequest:
    return store.create_system_approval(subject=subject, action=action, reason=reason, risk_tags=risk_tags or [])


def approve_immediately(store: RunStore, subject: str, action: str, reason: str, risk_tags: list[str] | None = None) -> ApprovalRequest:
    approval = create_approval(store, subject, action, reason, risk_tags)
    resolved = store.resolve_approval(approval.approvalId, True)
    return resolved or approval


def require_approved(
    store: RunStore,
    subject: str,
    action: str,
    approval_id: str | None,
    reason: str,
    risk_tags: list[str] | None = None,
) -> ApprovalRequest:
    if approval_id:
        approval = store.load_approval(approval_id)
        if approval is not None:
            gate = approval_gate(approval)
            if gate.subject == subject and gate.action == action and approval.status == ApprovalStatus.APPROVED:
                return approval
    raise ApprovalRequired(create_approval(store, subject, action, reason, risk_tags))
