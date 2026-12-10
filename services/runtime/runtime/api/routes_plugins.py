"""Plugins: install, enable, grant, call."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from ..approvals import ApprovalRequired
from ..governance import (
    evaluate_plugin_manifest,
)
from ..plugins import PluginError
from ..schemas import (
    ApprovalActionRequest,
    CapabilityGrant,
    PluginGrantRequest,
    PluginInstallRequest,
    PluginInstallResponse,
    PluginManifest,
    PluginToolCallRequest,
)


from fastapi import APIRouter

import runtime.api as api
from . import PluginRegistryResponse, _approval_response, _confirmed_id

router = APIRouter()


@router.get("/plugins", response_model=PluginRegistryResponse, response_model_by_alias=True)
def list_plugins() -> PluginRegistryResponse:
    records = api.STORE.list_plugin_records()
    return PluginRegistryResponse(plugins=[manifest for manifest, _ in records], riskReports=[report for _, report in records])


@router.post("/plugins/install", response_model=PluginInstallResponse, response_model_by_alias=True)
def install_plugin(payload: dict[str, Any]) -> PluginInstallResponse:
    if "sourcePath" in payload:
        try:
            return api.PLUGINS.install(PluginInstallRequest.model_validate(payload))
        except (PluginError, ValidationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        manifest = PluginManifest.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc

    report = evaluate_plugin_manifest(manifest)
    stored_manifest = manifest.model_copy(update={"enabled": False, "quarantined": True})
    api.STORE.save_plugin_record(stored_manifest, report)
    return PluginInstallResponse(
        manifest=stored_manifest,
        riskReport=report,
        accepted=report.accepted,
        installedPath=stored_manifest.installedPath,
        quarantined=stored_manifest.quarantined,
    )


@router.post("/plugins/{plugin_id}/enable", response_model_by_alias=True)
def enable_plugin(plugin_id: str, request: ApprovalActionRequest | None = None):
    request = request or ApprovalActionRequest()
    record = api.STORE.load_plugin_record(plugin_id)
    if record is None:
        raise HTTPException(status_code=404, detail="plugin not found")
    manifest, _ = record
    approval_id = _confirmed_id(request, f"plugin:{manifest.id}", "plugin.enable", f"Enable plugin {manifest.name}", ["plugin", "enable"])
    try:
        return api.PLUGINS.enable(plugin_id, approval_id)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except PluginError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/plugins/{plugin_id}/disable", response_model=PluginManifest, response_model_by_alias=True)
def disable_plugin(plugin_id: str) -> PluginManifest:
    try:
        return api.PLUGINS.disable(plugin_id)
    except PluginError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/plugins/{plugin_id}/grant", response_model_by_alias=True)
def grant_plugin(plugin_id: str, request: PluginGrantRequest):
    record = api.STORE.load_plugin_record(plugin_id)
    if record is None:
        raise HTTPException(status_code=404, detail="plugin not found")
    manifest, _ = record
    approval_id = _confirmed_id(
        ApprovalActionRequest(approvalId=request.approvalId, confirm=request.confirm),
        f"plugin:{manifest.id}",
        "plugin.grant",
        f"Grant capabilities to plugin {manifest.name}",
        ["plugin", "capability"],
    )
    try:
        return api.PLUGINS.grant(
            plugin_id,
            CapabilityGrant(
                subject=f"plugin:{plugin_id}",
                capability=request.capability,
                scopes=request.scopes,
                pathPolicies=request.pathPolicies,
                budget=request.budget,
                expiresAt=request.expiresAt,
            ),
            approval_id,
        )
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except PluginError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/plugins/{plugin_id}/tools/{tool_name}", response_model_by_alias=True)
def call_plugin_tool(plugin_id: str, tool_name: str, request: PluginToolCallRequest):
    try:
        return api.PLUGINS.call_tool(plugin_id, tool_name, request)
    except ApprovalRequired as exc:
        return _approval_response(exc)


