"""Health, setup status and proof reports."""

from __future__ import annotations


from fastapi import HTTPException

from ..schemas import (
    ProofReportRequest,
    ProofReportResult,
    SetupStatus,
)
from ..reports import export_proof_report
from ..setup_status import build_setup_status


from fastapi import APIRouter

import runtime.api as api

router = APIRouter()


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "constraint-native-runtime-v2", "sqlite": str(api.STORE.path)}


@router.get("/setup/status", response_model=SetupStatus, response_model_by_alias=True)
def setup_status() -> SetupStatus:
    return build_setup_status(api.STORE, api.WORKSPACE_ROOT)


@router.post("/reports/proof", response_model=ProofReportResult, response_model_by_alias=True)
def proof_report(request: ProofReportRequest) -> ProofReportResult:
    try:
        return export_proof_report(api.STORE, request, api.WORKSPACE_ROOT)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


