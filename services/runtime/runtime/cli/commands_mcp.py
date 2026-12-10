"""MCP commands: the stdio relay and the (legacy, gated) stdio gateway."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..approvals import ApprovalRequired, approval_required_response
from ..mcp_gateway import MCPGateway, MCPGatewayError, handle_mcp_request
from ..session_broker import run_stdio_relay
from ..schemas import (
    CapabilityGrant,
    MCPServerRegisterRequest,
    MCPToolPolicyRequest,
)
from ..storage import RunStore




def _mcp(args: argparse.Namespace) -> None:
    gateway = MCPGateway()
    try:
        if args.mcp_command == "servers" and args.mcp_servers_command == "list":
            print(json.dumps([server.model_dump(mode="json", by_alias=True) for server in gateway.list_servers()], indent=2))
        elif args.mcp_command == "servers" and args.mcp_servers_command == "register":
            server = gateway.register_server(MCPServerRegisterRequest(serverId=args.id, name=args.name, command=args.command, args=args.arg))
            print(json.dumps(server.model_dump(mode="json", by_alias=True), indent=2))
        elif args.mcp_command == "upstreams" and args.mcp_upstreams_command == "list":
            print(json.dumps([server.model_dump(mode="json", by_alias=True) for server in gateway.list_servers() if server.serverId != "constraint.native"], indent=2))
        elif args.mcp_command == "upstreams" and args.mcp_upstreams_command == "register":
            server = gateway.register_server(MCPServerRegisterRequest(serverId=args.id, name=args.name, command=args.command, args=args.arg))
            print(json.dumps(server.model_dump(mode="json", by_alias=True), indent=2))
        elif args.mcp_command == "upstreams" and args.mcp_upstreams_command == "enable":
            server = gateway.enable_server(args.server_id)
            print(json.dumps(server.model_dump(mode="json", by_alias=True), indent=2))
        elif args.mcp_command == "stdio-relay":
            run_stdio_relay(sys.stdin, sys.stdout)
        elif args.mcp_command == "stdio-gateway":
            _mcp_stdio_gateway(args)
        elif args.mcp_command == "tools" and args.mcp_tools_command == "policy":
            policy = gateway.set_tool_policy(
                args.tool_id,
                MCPToolPolicyRequest(
                    allowed=True,
                    pathPolicies=args.allow_read,
                    denyNetwork=args.deny_network,
                    confirm=args.confirm,
                ),
            )
            print(json.dumps(policy.model_dump(mode="json", by_alias=True), indent=2))
    except ApprovalRequired as exc:
        print(json.dumps(approval_required_response(exc.approval).model_dump(mode="json", by_alias=True), indent=2))
        raise SystemExit(2) from exc
    except MCPGatewayError as exc:
        print(json.dumps({"ok": False, "errorCode": "mcp_error", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc



def _mcp_stdio_gateway(args: argparse.Namespace) -> None:
    # Phase 1 Task 2b: this process opens the DB and signs, so whoever launches it needs the trust key.
    # Agents now get `mcp stdio-relay` instead; this path stays one release for compatibility, opt-in only.
    if os.getenv("CNA_ALLOW_LEGACY_GATEWAY") != "1":
        print("mcp stdio-gateway is deprecated and disabled: it signs events itself, so it needs the trust key. "
              "Use `mcp stdio-relay` with a session broker, or set CNA_ALLOW_LEGACY_GATEWAY=1 to run it anyway.", file=sys.stderr, flush=True)
        raise SystemExit(2)
    print("warning: mcp stdio-gateway is deprecated (self-signing); it will be removed in Phase 2.", file=sys.stderr, flush=True)
    store = RunStore()
    gateway = MCPGateway(store)
    grant = store.load_capability_grant(args.grant_id) if args.grant_id else None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
            response = _mcp_stdio_response(gateway, args.path_key, grant, request, args.source)
        except Exception as exc:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}
        if response is not None:
            print(json.dumps(response, separators=(",", ":")), flush=True)



def _mcp_stdio_response(gateway: MCPGateway, path_key: str, grant: CapabilityGrant | None, request: dict, source: str) -> dict | None:
    return handle_mcp_request(gateway, path_key, grant, request, source, workspace=Path.cwd())

