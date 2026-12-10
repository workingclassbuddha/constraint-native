"""Approval requests."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import create_approval
from ..schemas import (
    ApprovalCreateRequest,
    ApprovalRequest,
    ApprovalResolutionRequest,
)


from fastapi import APIRouter

import runtime.api as api

router = APIRouter()


@router.get("/approvals", response_model=list[ApprovalRequest], response_model_by_alias=True)
def list_approvals(status: str | None = None) -> list[ApprovalRequest]:
    return api.STORE.list_approvals(status=status)


@router.post("/approvals", response_model=ApprovalRequest, response_model_by_alias=True)
def create_approval_endpoint(request: ApprovalCreateRequest) -> ApprovalRequest:
    return create_approval(api.STORE, request.subject, request.action, request.reason, request.riskTags)


@router.post("/approvals/{approval_id}/resolve", response_model=ApprovalRequest, response_model_by_alias=True)
def resolve_approval(approval_id: str, resolution: ApprovalResolutionRequest) -> ApprovalRequest:
    approval = api.STORE.resolve_approval(approval_id, resolution.approved)
    if approval is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return approval


