"""Showcases and demos."""

from __future__ import annotations


from fastapi import HTTPException

from ..agents import AgentGatewayError
from ..approvals import ApprovalRequired
from ..schemas import (
    HermesFirewallDemoRequest,
    HermesFirewallDemoResult,
    ShowcaseDescriptor,
    ShowcaseRunRequest,
)
from ..showcases import showcase_descriptors


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.get("/showcases", response_model=list[ShowcaseDescriptor], response_model_by_alias=True)
def list_showcases() -> list[ShowcaseDescriptor]:
    return showcase_descriptors()


@router.post("/showcases/agent-firewall/run", response_model_by_alias=True)
def run_agent_firewall_showcase(request: ShowcaseRunRequest):
    try:
        return api.SHOWCASES.run_agent_firewall(request)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/demos/hermes-firewall/run", response_model=HermesFirewallDemoResult, response_model_by_alias=True)
def run_hermes_firewall_demo(request: HermesFirewallDemoRequest):
    try:
        return api.DEMOS.run(request)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


