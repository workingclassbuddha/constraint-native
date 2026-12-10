"""MCP servers, upstreams and tool policy."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import ApprovalRequired, approve_immediately
from ..schemas import (
    MCPServerManifest,
    MCPServerRegisterRequest,
    MCPToolDescriptor,
    MCPToolPolicyRequest,
)
from ..mcp_gateway import MCPGatewayError


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.get("/mcp/servers", response_model=list[MCPServerManifest], response_model_by_alias=True)
def list_mcp_servers() -> list[MCPServerManifest]:
    return api.MCP_GATEWAY.list_servers()


@router.get("/mcp/upstreams", response_model=list[MCPServerManifest], response_model_by_alias=True)
def list_mcp_upstreams() -> list[MCPServerManifest]:
    return api.MCP_GATEWAY.list_servers()


@router.post("/mcp/servers/register", response_model=MCPServerManifest, response_model_by_alias=True)
def register_mcp_server(request: MCPServerRegisterRequest) -> MCPServerManifest:
    try:
        return api.MCP_GATEWAY.register_server(request)
    except MCPGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/mcp/upstreams/register", response_model=MCPServerManifest, response_model_by_alias=True)
def register_mcp_upstream(request: MCPServerRegisterRequest) -> MCPServerManifest:
    return register_mcp_server(request)


@router.post("/mcp/servers/{server_id}/enable", response_model=MCPServerManifest, response_model_by_alias=True)
def enable_mcp_server(server_id: str) -> MCPServerManifest:
    try:
        return api.MCP_GATEWAY.enable_server(server_id)
    except MCPGatewayError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/mcp/upstreams/{server_id}/enable", response_model=MCPServerManifest, response_model_by_alias=True)
def enable_mcp_upstream(server_id: str) -> MCPServerManifest:
    return enable_mcp_server(server_id)


@router.post("/mcp/servers/{server_id}/disable", response_model=MCPServerManifest, response_model_by_alias=True)
def disable_mcp_server(server_id: str) -> MCPServerManifest:
    try:
        return api.MCP_GATEWAY.disable_server(server_id)
    except MCPGatewayError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/mcp/upstreams/{server_id}/disable", response_model=MCPServerManifest, response_model_by_alias=True)
def disable_mcp_upstream(server_id: str) -> MCPServerManifest:
    return disable_mcp_server(server_id)


@router.get("/mcp/servers/{server_id}/tools", response_model=list[MCPToolDescriptor], response_model_by_alias=True)
def list_mcp_tools(server_id: str) -> list[MCPToolDescriptor]:
    try:
        return api.MCP_GATEWAY.list_tools(server_id)
    except MCPGatewayError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/mcp/upstreams/{server_id}/tools", response_model=list[MCPToolDescriptor], response_model_by_alias=True)
def list_mcp_upstream_tools(server_id: str) -> list[MCPToolDescriptor]:
    return list_mcp_tools(server_id)


@router.post("/mcp/tools/{tool_id:path}/policy", response_model_by_alias=True)
def set_mcp_tool_policy(tool_id: str, request: MCPToolPolicyRequest):
    approval_id = request.approvalId
    if request.confirm:
        approval_id = approve_immediately(
            api.STORE,
            f"mcp:{tool_id}",
            "mcp.tool.policy",
            f"Update MCP policy for {tool_id}",
            ["mcp", "policy"],
        ).approvalId
        request = request.model_copy(update={"approvalId": approval_id})
    try:
        return api.MCP_GATEWAY.set_tool_policy(tool_id, request)
    except ApprovalRequired as exc:
        return _approval_response(exc)
    except MCPGatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


