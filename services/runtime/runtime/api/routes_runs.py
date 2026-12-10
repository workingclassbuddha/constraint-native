"""Runs: start, inspect, stream, cancel, resume, approve."""

from __future__ import annotations

import asyncio
import json

from fastapi import BackgroundTasks, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from ..agent import TERMINAL_STATUSES
from ..governance import (
    otel_export_for_path,
)
from ..schemas import AgentStatus, ProviderConfig, RunRequest, RunResponse
from ..schemas import (
    ApprovalResolutionRequest,
    ExecutionPath,
)


from fastapi import APIRouter

import runtime.api as api
from . import _last_event_id

router = APIRouter()


@router.post("/runs", response_model=RunResponse, response_model_by_alias=True)
def start_run(request: RunRequest, background_tasks: BackgroundTasks) -> RunResponse:
    response = api.RUNTIME.start_run(request)
    if response.run.status == AgentStatus.RUNNING:
        background_tasks.add_task(api.RUNTIME.continue_run, response.run.runId)
    return response


@router.post("/runs/mock", response_model=RunResponse, response_model_by_alias=True)
def run_mock(request: RunRequest, background_tasks: BackgroundTasks) -> RunResponse:
    provider_config = request.providerConfig or ProviderConfig(provider="mock")
    request = request.model_copy(update={"provider": "mock", "providerConfig": provider_config.model_copy(update={"provider": "mock", "live": False})})
    return start_run(request, background_tasks)


@router.get("/runs/{run_id}", response_model=RunResponse, response_model_by_alias=True)
def get_run(run_id: str) -> RunResponse:
    response = api.STORE.load_response(run_id)
    if response is None:
        raise HTTPException(status_code=404, detail="run not found")
    response.events = api.STORE.list_events(run_id)
    return response


@router.get("/runs/{run_id}/trace")
def get_trace(run_id: str):
    response = api.STORE.load_response(run_id)
    if response is None:
        raise HTTPException(status_code=404, detail="run not found")
    return response.trace


@router.get("/runs/{run_id}/path", response_model=ExecutionPath, response_model_by_alias=True)
def get_execution_path(run_id: str) -> ExecutionPath:
    path = api.STORE.load_execution_path(run_id)
    if path is None:
        raise HTTPException(status_code=404, detail="run not found")
    return path


@router.get("/runs/{run_id}/otel")
def get_otel_export(run_id: str) -> dict:
    path = api.STORE.load_execution_path(run_id)
    if path is None:
        raise HTTPException(status_code=404, detail="run not found")
    return otel_export_for_path(path)


@router.get("/runs/{run_id}/events")
async def stream_events(request: Request, run_id: str, after: int = Query(0, ge=0)):
    if api.STORE.load_response(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")
    last_event_id = _last_event_id(request)
    start_after = max(after, last_event_id or 0)

    async def event_stream():
        last = start_after
        idle_after_terminal = False
        while True:
            events = api.STORE.list_events(run_id, after=last)
            for event in events:
                last = event.sequence
                payload = json.dumps(event.model_dump(mode="json", by_alias=True))
                yield f"id: {event.sequence}\nevent: {event.type}\ndata: {payload}\n\n"
            response = api.STORE.load_response(run_id)
            if response and response.run.status in TERMINAL_STATUSES:
                if idle_after_terminal:
                    break
                idle_after_terminal = True
            await asyncio.sleep(0.25)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@router.post("/runs/{run_id}/cancel", response_model=RunResponse, response_model_by_alias=True)
def cancel_run(run_id: str) -> RunResponse:
    if api.STORE.load_response(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")
    api.RUNTIME.cancel_run(run_id)
    response = api.STORE.load_response(run_id)
    if response is None:
        raise HTTPException(status_code=404, detail="run not found")
    response.events = api.STORE.list_events(run_id)
    return response


@router.post("/runs/{run_id}/resume", response_model=RunResponse, response_model_by_alias=True)
def resume_run(run_id: str, background_tasks: BackgroundTasks) -> RunResponse:
    response = api.STORE.load_response(run_id)
    if response is None:
        raise HTTPException(status_code=404, detail="run not found")
    if response.run.status not in TERMINAL_STATUSES:
        response.run.status = AgentStatus.RUNNING
        response.run.completedAt = None
        api.STORE.save_response(response)
        background_tasks.add_task(api.RUNTIME.continue_run, run_id)
    response.events = api.STORE.list_events(run_id)
    return response


@router.get("/runs/{run_id}/diff")
def get_diff(run_id: str) -> dict[str, str]:
    try:
        return {"runId": run_id, "diff": api.RUNTIME.diff_for_run(run_id)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="run not found") from exc


@router.post("/runs/{run_id}/approvals/{approval_id}", response_model=RunResponse, response_model_by_alias=True)
def resolve_run_approval(run_id: str, approval_id: str, resolution: ApprovalResolutionRequest, background_tasks: BackgroundTasks) -> RunResponse:
    approval = api.STORE.resolve_approval(approval_id, resolution.approved)
    if approval is None or approval.runId != run_id:
        raise HTTPException(status_code=404, detail="approval not found")
    response = api.STORE.load_response(run_id)
    if response is None:
        raise HTTPException(status_code=404, detail="run not found")
    if resolution.approved:
        response.run.status = AgentStatus.RUNNING
        response.run.completedAt = None
        api.STORE.save_response(response)
        background_tasks.add_task(api.RUNTIME.continue_run, run_id)
    else:
        response.run.status = AgentStatus.BLOCKED
        api.STORE.save_response(response)
    response.events = api.STORE.list_events(run_id)
    return response


