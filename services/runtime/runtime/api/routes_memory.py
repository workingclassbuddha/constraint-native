"""Memory records."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import ApprovalRequired, approve_immediately, require_approved
from ..governance import (
    normalize_memory_record,
)
from ..schemas import (
    MemoryWriteRequest,
    MemoryRecord,
    MemorySearchRequest,
)
from ..secrets import scan_secrets


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.get("/memory", response_model=list[MemoryRecord], response_model_by_alias=True)
def list_memory() -> list[MemoryRecord]:
    return api.STORE.list_memory_records()


@router.post("/memory", response_model_by_alias=True)
def create_memory(payload: dict):
    if "record" in payload:
        request = MemoryWriteRequest.model_validate(payload)
    else:
        request = MemoryWriteRequest(record=MemoryRecord.model_validate(payload))
    normalized = normalize_memory_record(request.record)
    secret_scan = scan_secrets(normalized.value)
    if normalized.taintStatus != "clean" or not secret_scan.clean:
        raise HTTPException(status_code=400, detail="memory persistence blocked: tainted or secret-bearing memory")
    approval_id = request.approvalId
    if request.confirm:
        approval_id = approve_immediately(api.STORE, "memory", "memory.write", "Persist an audited memory record", ["memory"]).approvalId
    try:
        require_approved(api.STORE, "memory", "memory.write", approval_id, "Persist an audited memory record", ["memory"])
    except ApprovalRequired as exc:
        return _approval_response(exc)
    return api.STORE.save_memory_record(normalized)


@router.post("/memory/search", response_model=list[MemoryRecord], response_model_by_alias=True)
def search_memory(request: MemorySearchRequest) -> list[MemoryRecord]:
    return api.STORE.search_memory_records(request.query, request.kinds, include_quarantined=request.includeQuarantined)


@router.post("/memory/{memory_id}/quarantine", response_model=MemoryRecord, response_model_by_alias=True)
def quarantine_memory(memory_id: str) -> MemoryRecord:
    record = api.STORE.quarantine_memory_record(memory_id)
    if record is None:
        raise HTTPException(status_code=404, detail="memory record not found")
    return record


