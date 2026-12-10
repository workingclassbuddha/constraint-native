"""Policy bundles, evaluation and presets."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import ApprovalRequired
from ..schemas import (
    PolicyBundle,
    PolicyDecision,
    PolicyEvaluationRequest,
    PolicyPreset,
    PolicyPresetInstallRequest,
)
from ..policy import active_policy_bundle, evaluate_policy_request, install_policy_bundle
from ..policy_presets import install_policy_preset, list_policy_presets


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.get("/policy/bundles", response_model=list[PolicyBundle], response_model_by_alias=True)
def list_policy_bundles() -> list[PolicyBundle]:
    active_policy_bundle(api.STORE)
    return api.STORE.list_policy_bundles()


@router.post("/policy/bundles/install", response_model=PolicyBundle, response_model_by_alias=True)
def install_policy_bundle_endpoint(bundle: PolicyBundle) -> PolicyBundle:
    try:
        return install_policy_bundle(api.STORE, bundle)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/policy/evaluate", response_model=PolicyDecision, response_model_by_alias=True)
def evaluate_policy_endpoint(request: PolicyEvaluationRequest) -> PolicyDecision:
    return evaluate_policy_request(api.STORE, request)


@router.get("/policy/presets", response_model=list[PolicyPreset], response_model_by_alias=True)
def list_policy_preset_endpoint() -> list[PolicyPreset]:
    return list_policy_presets()


@router.post("/policy/presets/{preset_id}/install", response_model_by_alias=True)
def install_policy_preset_endpoint(preset_id: str, request: PolicyPresetInstallRequest):
    try:
        return install_policy_preset(api.STORE, preset_id, request, api.WORKSPACE_ROOT)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


