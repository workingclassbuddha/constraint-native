"""Evolution proposals and gauntlet evals."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import ApprovalRequired, require_approved
from ..governance import (
    deterministic_gauntlet,
    evaluate_promotion,
)
from ..schemas import (
    ApprovalActionRequest,
    EvolutionProposal,
    GauntletRequest,
    GauntletRun,
)
from ..signing import sign_json


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response, _confirmed_id

router = APIRouter()


@router.post("/evolution/proposals", response_model=EvolutionProposal, response_model_by_alias=True)
def create_evolution_proposal(proposal: EvolutionProposal) -> EvolutionProposal:
    payload = proposal.model_dump(mode="json", by_alias=True, exclude={"signature"})
    signature = proposal.signature or sign_json(payload)
    stored = proposal.model_copy(update={"status": "quarantined", "signature": signature})
    return api.STORE.save_evolution_proposal(stored)


@router.get("/evolution/proposals", response_model=list[EvolutionProposal], response_model_by_alias=True)
def list_evolution_proposals() -> list[EvolutionProposal]:
    return api.STORE.list_evolution_proposals()


@router.get("/evolution/proposals/{proposal_id}", response_model=EvolutionProposal, response_model_by_alias=True)
def get_evolution_proposal(proposal_id: str) -> EvolutionProposal:
    proposal = api.STORE.load_evolution_proposal(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail="evolution proposal not found")
    return proposal


@router.post("/evolution/proposals/{proposal_id}/promote", response_model_by_alias=True)
def promote_evolution_proposal(proposal_id: str, request: ApprovalActionRequest | None = None):
    proposal = api.STORE.load_evolution_proposal(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail="evolution proposal not found")
    request = request or ApprovalActionRequest()
    approval_id = _confirmed_id(request, f"evolution:{proposal_id}", "evolution.promote", f"Promote evolution proposal {proposal.title}", ["evolution", "promotion"])
    try:
        require_approved(api.STORE, f"evolution:{proposal_id}", "evolution.promote", approval_id, f"Promote evolution proposal {proposal.title}", ["evolution", "promotion"])
    except ApprovalRequired as exc:
        return _approval_response(exc)
    gauntlet = api.STORE.load_gauntlet_run(proposal.gauntletRunId) if proposal.gauntletRunId else None
    result = evaluate_promotion(proposal, gauntlet)
    if result.promoted:
        proposal = proposal.model_copy(update={"status": "active"})
    api.STORE.save_evolution_proposal(proposal, result)
    return result


@router.post("/evals/gauntlet", response_model=GauntletRun, response_model_by_alias=True)
def run_gauntlet(request: GauntletRequest | None = None) -> GauntletRun:
    request = request or GauntletRequest()
    run = deterministic_gauntlet(include_live_provider=request.includeLiveProvider, selected_cases=request.cases)
    return api.STORE.save_gauntlet_run(run)


@router.get("/evals/{eval_id}", response_model=GauntletRun, response_model_by_alias=True)
def get_gauntlet(eval_id: str) -> GauntletRun:
    run = api.STORE.load_gauntlet_run(eval_id)
    if run is None:
        raise HTTPException(status_code=404, detail="eval not found")
    return run


