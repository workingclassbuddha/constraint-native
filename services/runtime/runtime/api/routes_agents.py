"""Agents: registry, preflight, runs and interactive sessions."""

from __future__ import annotations

import asyncio
import json

from fastapi import HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from ..agents import AgentGatewayError
from ..approvals import ApprovalRequired, approve_immediately
from ..schemas import AgentStatus
from ..schemas import (
    AgentBlastRadius,
    AgentManifest,
    AgentPrepareRequest,
    AgentPreflight,
    AgentRegisterRequest,
    AgentRunProfile,
    AgentSession,
    InteractiveAgentInputRequest,
    InteractiveAgentResizeRequest,
    InteractiveAgentSessionResult,
    InteractiveAgentStartRequest,
)


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.get("/agents", response_model=list[AgentManifest], response_model_by_alias=True)
def list_agents() -> list[AgentManifest]:
    return api.AGENTS.list_agents()


@router.post("/agents/register", response_model=AgentManifest, response_model_by_alias=True)
def register_agent(request: AgentRegisterRequest | None = None) -> AgentManifest:
    try:
        return api.AGENTS.register_agent(request or AgentRegisterRequest(kind="codex"))
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/{agent_id}/run", response_model_by_alias=True)
def run_agent(agent_id: str, request: AgentRunProfile):
    approval_id = request.approvalId
    if request.confirm:
        normalized_agent_id = agent_id
        if agent_id in {"codex", "codex-cli"}:
            normalized_agent_id = "codex-cli"
        elif agent_id in {"hermes", "hermes-cli"}:
            normalized_agent_id = "hermes"
        elif agent_id in {"claude", "claude-code"}:
            normalized_agent_id = "claude-code"
        elif agent_id in {"openclaw", "openclaw-gateway"}:
            normalized_agent_id = "openclaw"
        manifest = api.STORE.load_agent_manifest(normalized_agent_id)
        if manifest is None and normalized_agent_id == "codex-cli":
            manifest = api.AGENTS.ensure_codex_agent()
        if manifest is None and normalized_agent_id == "hermes":
            manifest = api.AGENTS.ensure_hermes_agent()
        if manifest is None and normalized_agent_id == "claude-code":
            manifest = api.AGENTS.ensure_claude_agent()
        if manifest is None and normalized_agent_id == "openclaw":
            manifest = api.AGENTS.ensure_openclaw_agent()
        if manifest is None:
            raise HTTPException(status_code=404, detail="agent not found")
        approval_id = approve_immediately(
            api.STORE,
            f"agent:{manifest.agentId}",
            "agent.run",
            f"Run {manifest.name} inside full containment",
            ["agent", "containment", "mcp"],
        ).approvalId
        request = request.model_copy(update={"approvalId": approval_id})
    try:
        return api.AGENTS.run_agent(agent_id, request)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/{agent_id}/prepare", response_model_by_alias=True)
def prepare_agent(agent_id: str, request: AgentPrepareRequest):
    try:
        return api.AGENTS.prepare_agent(agent_id, request)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except (AgentGatewayError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/agents/{agent_id}/preflight", response_model=AgentPreflight, response_model_by_alias=True)
def agent_preflight(agent_id: str) -> AgentPreflight:
    try:
        return api.AGENTS.preflight(agent_id)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/agents/hermes/preflight", response_model=AgentPreflight, response_model_by_alias=True)
def hermes_preflight() -> AgentPreflight:
    return agent_preflight("hermes")


@router.post("/agents/{agent_id}/sessions/start", response_model=InteractiveAgentSessionResult, response_model_by_alias=True)
def start_interactive_agent_session(agent_id: str, request: InteractiveAgentStartRequest) -> InteractiveAgentSessionResult:
    try:
        return api.AGENTS.start_interactive_session(agent_id, request)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/sessions/{session_id}/input", response_model=InteractiveAgentSessionResult, response_model_by_alias=True)
def send_interactive_agent_input(session_id: str, request: InteractiveAgentInputRequest) -> InteractiveAgentSessionResult:
    try:
        return api.AGENTS.send_interactive_input(session_id, request.text)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/sessions/{session_id}/resize", response_model=InteractiveAgentSessionResult, response_model_by_alias=True)
def resize_interactive_agent_session(session_id: str, request: InteractiveAgentResizeRequest) -> InteractiveAgentSessionResult:
    try:
        return api.AGENTS.resize_interactive_session(session_id, request)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/sessions/{session_id}/stop", response_model=InteractiveAgentSessionResult, response_model_by_alias=True)
def stop_interactive_agent_session(session_id: str) -> InteractiveAgentSessionResult:
    try:
        return api.AGENTS.stop_interactive_session(session_id)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/agents/sessions/{session_id}/interactive", response_model=InteractiveAgentSessionResult, response_model_by_alias=True)
def get_interactive_agent_session(session_id: str) -> InteractiveAgentSessionResult:
    try:
        return api.AGENTS.interactive_session_result(session_id)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/agents/sessions/{session_id}/stream")
async def stream_interactive_agent_session(request: Request, session_id: str, after: int = Query(0, ge=0)):
    async def event_stream():
        cursor = after
        idle_after_exit = False
        while True:
            if await request.is_disconnected():
                break
            try:
                events = api.AGENTS.interactive_output_after(session_id, cursor)
            except AgentGatewayError as exc:
                yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
                break
            for event in events:
                cursor = max(cursor, event.sequence)
                yield f"data: {event.model_dump_json(by_alias=True)}\n\n"
            result = api.AGENTS.interactive_session_result(session_id)
            if result.session.status != AgentStatus.RUNNING:
                if idle_after_exit:
                    break
                idle_after_exit = True
            await asyncio.sleep(0.25)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@router.get("/agents/{agent_id}/sessions", response_model=list[AgentSession], response_model_by_alias=True)
def list_agent_sessions(agent_id: str) -> list[AgentSession]:
    return api.AGENTS.list_sessions(agent_id)


@router.get("/agents/sessions/{session_id}", response_model=AgentSession, response_model_by_alias=True)
def get_agent_session(session_id: str) -> AgentSession:
    try:
        return api.AGENTS.get_session(session_id)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/agents/sessions/{session_id}/blast-radius", response_model=AgentBlastRadius, response_model_by_alias=True)
def get_agent_blast_radius(session_id: str) -> AgentBlastRadius:
    try:
        return api.AGENTS.blast_radius(session_id)
    except AgentGatewayError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


