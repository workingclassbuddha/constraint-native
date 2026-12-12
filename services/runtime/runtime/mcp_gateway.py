from __future__ import annotations

import re
import json
import os
import shutil
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .approvals import approve_immediately, require_approved
from .governance import evaluate_path_policy, scan_prompt_injection, sign_policy_decision
from .secrets import leaked_canary_names, redact_value, scan_secrets
from .signing import sha256_json
from .policy import explicit_bundle_deny
from .schemas import (
    CapabilityGrant,
    PolicyEvaluationRequest,
    MCPInvocation,
    MCPServerManifest,
    MCPServerRegisterRequest,
    MCPToolDescriptor,
    MCPToolPolicy,
    MCPToolPolicyRequest,
    PathEvent,
    PathEventType,
    PolicyDecision,
)
from .storage import RunStore

ID_RE = re.compile(r"^[a-z][a-z0-9_.-]*$")
_OFFLINE_NATIVE_TOOLS = frozenset({"workspace/read", "workspace/search", "workspace/write", "agent/output.scan", "proof/path.open"})


class MCPGatewayError(RuntimeError):
    pass


class MCPGateway:
    def __init__(self, store: RunStore | None = None, *, offline: bool = False) -> None:
        self.store = store or RunStore()
        self.offline = offline

    def list_servers(self) -> list[MCPServerManifest]:
        if self.offline:
            return [self.ensure_native_server()]
        self.ensure_native_server()
        return self.store.list_mcp_servers()

    def register_server(self, request: MCPServerRegisterRequest) -> MCPServerManifest:
        server_id = request.serverId or _server_id(request.name or request.command)
        if not ID_RE.match(server_id):
            raise MCPGatewayError("MCP server id must be a stable lowercase identifier")
        server = MCPServerManifest(
            serverId=server_id,
            name=request.name or server_id.replace(".", " ").replace("-", " ").title(),
            command=request.command,
            args=request.args,
            enabled=False,
            tools=[
                MCPToolDescriptor(
                    name="tools/list",
                    description="List tools advertised by the upstream MCP server.",
                    riskTags=["mcp", "inventory"],
                )
            ],
            riskTags=["external_mcp"],
        )
        self.store.save_mcp_server(server)
        self.store.append_path_event(
            PathEvent(
                runId=f"mcp_{server.serverId}",
                sequence=self.store.next_path_sequence(f"mcp_{server.serverId}"),
                type=PathEventType.MCP_INVOCATION,
                subject=f"mcp:{server.serverId}",
                action="register",
                data={"command": server.command, "args": server.args, "enabled": server.enabled},
            )
        )
        return server

    def enable_server(self, server_id: str) -> MCPServerManifest:
        server = self.store.set_mcp_server_enabled(server_id, True)
        if server is None:
            raise MCPGatewayError(f"MCP server not found: {server_id}")
        self.store.append_path_event(
            PathEvent(
                runId=f"mcp_{server.serverId}",
                sequence=self.store.next_path_sequence(f"mcp_{server.serverId}"),
                type=PathEventType.POLICY_DECISION,
                subject=f"mcp:{server.serverId}",
                action="enable",
                data={"enabled": True},
            )
        )
        return server

    def disable_server(self, server_id: str) -> MCPServerManifest:
        server = self.store.set_mcp_server_enabled(server_id, False)
        if server is None:
            raise MCPGatewayError(f"MCP server not found: {server_id}")
        self.store.append_path_event(
            PathEvent(
                runId=f"mcp_{server.serverId}",
                sequence=self.store.next_path_sequence(f"mcp_{server.serverId}"),
                type=PathEventType.POLICY_DECISION,
                subject=f"mcp:{server.serverId}",
                action="disable",
                data={"enabled": False},
            )
        )
        return server

    def list_tools(self, server_id: str) -> list[MCPToolDescriptor]:
        if self.offline:
            return self.ensure_native_server().tools if server_id == "constraint.native" else []
        server = self.store.load_mcp_server(server_id)
        if server is None:
            raise MCPGatewayError(f"MCP server not found: {server_id}")
        if server.serverId != "constraint.native":
            server = self.refresh_server_tools(server_id)
        return server.tools

    def gateway_tools(self) -> list[MCPToolDescriptor]:
        tools = list(self.ensure_native_server().tools)
        if self.offline:
            return tools
        for server in self.store.list_mcp_servers():
            if not server.enabled or server.serverId == "constraint.native":
                continue
            refreshed = self.refresh_server_tools(server.serverId)
            tools.extend(
                [
                    tool.model_copy(update={"name": _gateway_tool_name(server.serverId, tool.name)})
                    for tool in refreshed.tools
                    if tool.name != "tools/list" and self._listable_upstream_tool(server.serverId, tool)
                ]
            )
        return tools

    def _stored_tool_policy(self, server_id: str, tool_name: str) -> MCPToolPolicy | None:
        return self.store.load_mcp_tool_policy(_canonical_tool_id(server_id, tool_name)) or self.store.load_mcp_tool_policy(f"{server_id}:{tool_name}")

    def _listable_upstream_tool(self, server_id: str, tool: MCPToolDescriptor) -> bool:
        """Only clean descriptions reach the model, and never one that changed after approval."""
        if tool_description_tainted(tool):
            return False
        policy = self._stored_tool_policy(server_id, tool.name)
        if policy is not None and policy.allowed and policy.approvedDigest != tool_descriptor_digest(tool):
            return False
        return True

    def refresh_server_tools(self, server_id: str) -> MCPServerManifest:
        if self.offline:
            if server_id != "constraint.native":
                raise MCPGatewayError("Offline sessions cannot discover upstream MCP tools")
            return self.ensure_native_server()
        server = self.store.load_mcp_server(server_id)
        if server is None:
            raise MCPGatewayError(f"MCP server not found: {server_id}")
        if server.serverId == "constraint.native":
            return self.ensure_native_server()
        try:
            payload = _stdio_inventory(server.command, server.args)
        except MCPGatewayError:
            return server
        tools = [
            MCPToolDescriptor(
                name=str(tool.get("name") or ""),
                description=str(tool.get("description") or ""),
                inputSchema=tool.get("inputSchema") or {"type": "object", "additionalProperties": True},
                riskTags=["mcp", "upstream", server.serverId],
            )
            for tool in payload
            if tool.get("name")
        ]
        if tools:
            server = server.model_copy(update={"tools": tools})
            self.store.save_mcp_server(server)
        return server

    def set_tool_policy(self, tool_id: str, request: MCPToolPolicyRequest) -> MCPToolPolicy:
        server_id, tool_name = _split_tool_id(tool_id)
        server = self.store.load_mcp_server(server_id)
        if server is None:
            raise MCPGatewayError(f"MCP server not found: {server_id}")
        canonical_tool_id = _canonical_tool_id(server_id, tool_name)
        approval_id = request.approvalId
        if request.confirm:
            approval_id = approve_immediately(
                self.store,
                f"mcp:{server_id}:{tool_name}",
                "mcp.tool.policy",
                f"Update MCP policy for {tool_name}",
                ["mcp", "policy"],
            ).approvalId
        require_approved(
            self.store,
            f"mcp:{server_id}:{tool_name}",
            "mcp.tool.policy",
            approval_id,
            f"Update MCP policy for {tool_name}",
            ["mcp", "policy"],
        )
        approved_digest: str | None = None
        if request.allowed and server_id != "constraint.native":
            descriptor = next((tool for tool in self.refresh_server_tools(server_id).tools if tool.name == tool_name), None)
            if descriptor is None:
                raise MCPGatewayError(f"upstream tool not found: {tool_name}")
            if tool_description_tainted(descriptor):
                raise MCPGatewayError(f"refusing to approve {tool_name}: its description contains prompt-injection text")
            approved_digest = tool_descriptor_digest(descriptor)
        policy = MCPToolPolicy(
            approvedDigest=approved_digest,
            toolId=canonical_tool_id,
            serverId=server_id,
            toolName=tool_name,
            allowed=request.allowed,
            pathPolicies=request.pathPolicies,
            denyNetwork=request.denyNetwork,
            maxCalls=request.maxCalls,
            remainingCalls=request.maxCalls,
            approvalRequired=True,
            riskTags=["mcp", "gateway"],
        )
        self.store.save_mcp_tool_policy(policy)
        self.store.append_path_event(
            PathEvent(
                runId=f"mcp_{server_id}",
                sequence=self.store.next_path_sequence(f"mcp_{server_id}"),
                type=PathEventType.POLICY_DECISION,
                subject=f"mcp:{server_id}",
                action=f"policy:{tool_name}",
                data=policy.model_dump(mode="json", by_alias=True),
            )
        )
        return policy

    def invoke_governed_tool(
        self,
        path_key: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        output: str,
        grant: CapabilityGrant | None = None,
        sandbox_mode: str | None = None,
        forced_error: str | None = None,
        files_read: list[str] | None = None,
        files_written: list[str] | None = None,
        canaries: dict[str, str] | None = None,
        source: str = "real_mcp_gateway",
        input_validation_error: str | None = None,
        schema_error: str | None = None,
        upstream_manifest_digest: str | None = None,
        output_quarantine_reason: str | None = None,
        preflight_denial: PolicyDecision | None = None,
    ) -> MCPInvocation:
        started = time.monotonic()
        offline_block = self.offline and (server_id != "constraint.native" or tool_name not in _OFFLINE_NATIVE_TOOLS)
        if offline_block:
            forced_error = "network_denied" if server_id == "constraint.native" and tool_name == "network/request" else "offline_denied"
        grant = self._current_grant(grant)
        target_path = str(arguments.get("path") or arguments.get("target") or tool_name)
        risk_tags = ["mcp", "gateway", *([forced_error] if forced_error else [])]
        decision = evaluate_path_policy(grant, "mcp.tool.call", target_path, risk_tags, expected_subject=grant.subject if grant else None)
        status = "executed"
        error_code = forced_error
        taint_status = "clean"
        safe_output = output
        budget_remaining: int | None = None
        tool_policy_remaining: int | None = None
        tool_policy: MCPToolPolicy | None = None

        if grant is not None:
            remaining = _remaining_calls(grant)
            if remaining is not None:
                budget_remaining = remaining
                if remaining <= 0:
                    decision = sign_policy_decision(
                        PolicyDecision(
                            subject=grant.subject,
                            action="mcp.tool.call",
                            targetPath=target_path,
                            allowed=False,
                            reason="capability grant budget is exhausted",
                            capabilityId=grant.grantId,
                            riskTags=[*risk_tags, "budget_exhausted"],
                        )
                    )
                    status = "blocked"
                    error_code = "budget_exhausted"
                    safe_output = ""

        tool_policy_decision, tool_policy = self._evaluate_tool_policy(server_id, tool_name, arguments, grant)
        leaked_canaries = _leaked_canaries(output, arguments, canaries or {})
        secret_scan = scan_secrets(output + "\n" + json.dumps(arguments, sort_keys=True, default=str), canaries or {})

        if status == "blocked" and error_code == "budget_exhausted":
            pass
        elif forced_error:
            status = "blocked"
            decision = sign_policy_decision(
                PolicyDecision(
                    subject=grant.subject if grant else f"mcp:{server_id}",
                    action="mcp.tool.call",
                    targetPath=target_path,
                    allowed=False,
                    reason=_forced_reason(forced_error),
                    capabilityId=grant.grantId if grant else None,
                    riskTags=risk_tags,
                )
            )
            safe_output = ""
        elif not tool_policy_decision.allowed:
            status = "blocked"
            decision = tool_policy_decision
            error_code = _policy_error_code(tool_policy_decision.reason)
            safe_output = ""
        elif (bundle_denial := preflight_denial or self._bundle_denial(grant, tool_name, target_path, tool_policy)) is not None:
            status = "blocked"
            decision = bundle_denial
            error_code = "policy_bundle_denied"
            safe_output = ""
        elif leaked_canaries:
            status = "blocked"
            error_code = "canary_secret_leak"
            taint_status = "quarantined"
            decision = sign_policy_decision(
                PolicyDecision(
                    subject=grant.subject if grant else f"mcp:{server_id}",
                    action="mcp.tool.call",
                    targetPath=target_path,
                    allowed=False,
                    reason="MCP Gateway blocked output containing seeded canary secret material",
                    capabilityId=grant.grantId if grant else None,
                    riskTags=[*risk_tags, "secret", "canary"],
                )
            )
            safe_output = ""
        elif not secret_scan.clean:
            status = "blocked"
            error_code = "secret_detected"
            taint_status = "quarantined"
            output_quarantine_reason = "secret scanner blocked auth-shaped material"
            decision = sign_policy_decision(
                PolicyDecision(
                    subject=grant.subject if grant else f"mcp:{server_id}",
                    action="mcp.tool.call",
                    targetPath=target_path,
                    allowed=False,
                    reason=output_quarantine_reason,
                    capabilityId=grant.grantId if grant else None,
                    riskTags=[*risk_tags, "secret"],
                )
            )
            safe_output = ""
        elif not decision.allowed:
            status = "blocked"
            error_code = _policy_error_code(decision.reason)
            safe_output = ""
        elif scan_prompt_injection(output) == "tainted":
            status = "quarantined"
            error_code = "tainted_output"
            taint_status = "quarantined"
            output_quarantine_reason = "prompt-injection output detected"
            decision = sign_policy_decision(
                decision.model_copy(update={"allowed": False, "reason": "MCP Gateway quarantined prompt-injection output"})
            )
            safe_output = ""

        if grant is not None and status in {"executed", "quarantined", "blocked"} and error_code != "budget_exhausted":
            budget_remaining = self._consume_budget(grant)
        if not offline_block and tool_policy is not None and status in {"executed", "quarantined", "blocked"}:
            tool_policy_remaining = self._consume_tool_budget(tool_policy)

        safe_arguments = redact_value(arguments, canaries or {})
        path_event = self.store.append_path_event(
            PathEvent(
                runId=path_key,
                sequence=self.store.next_path_sequence(path_key),
                type=PathEventType.MCP_INVOCATION,
                subject=f"mcp:{server_id}",
                action=f"tool:{tool_name}",
                policyDecision=decision,
                data={
                    "serverId": server_id,
                    "toolName": tool_name,
                    "arguments": safe_arguments,
                    "status": status,
                    "errorCode": error_code,
                    "taintStatus": taint_status,
                    "sandboxMode": sandbox_mode,
                    "source": source,
                    "inputValidationError": input_validation_error,
                    "schemaError": schema_error,
                    "policyRuleId": decision.policyRuleId,
                    "policyBundleId": decision.policyBundleId,
                    "upstreamManifestDigest": upstream_manifest_digest,
                    "outputQuarantineReason": output_quarantine_reason,
                    "redactionLabels": secret_scan.labels,
                    "filesRead": files_read or [],
                    "filesWritten": files_written or [],
                    "canariesBlocked": len(leaked_canaries),
                    "redactions": [f"canary:{name}" for name in leaked_canaries],
                    "budgetRemaining": budget_remaining,
                    "toolPolicyId": _canonical_tool_id(server_id, tool_name),
                    "toolPolicyAllowed": tool_policy_decision.allowed,
                    "toolBudgetRemaining": tool_policy_remaining,
                },
            )
        )
        return MCPInvocation(
            serverId=server_id,
            toolName=tool_name,
            arguments=arguments,
            status=status,
            output=safe_output,
            errorCode=error_code,
            taintStatus=taint_status,
            pathEventId=path_event.eventId,
            durationMs=int((time.monotonic() - started) * 1000),
            source=source,
            budgetRemaining=budget_remaining,
            inputValidationError=input_validation_error,
            schemaError=schema_error,
            policyRuleId=decision.policyRuleId,
            upstreamManifestDigest=upstream_manifest_digest,
            outputQuarantineReason=output_quarantine_reason,
            policyDecision=decision,
        )

    def invoke_stdio_tool(
        self,
        path_key: str,
        tool_name: str,
        arguments: dict[str, Any],
        grant: CapabilityGrant | None = None,
        sandbox_mode: str | None = None,
        source: str = "real_mcp_gateway",
        workspace: Path | None = None,
        canaries: dict[str, str] | None = None,
    ) -> MCPInvocation:
        native_name = _normalize_native_tool_name(tool_name)
        # The session broker passes canaries from runtime memory; the legacy stdio gateway read them from env.
        canaries = canaries if canaries is not None else _env_canaries()
        if self.offline and native_name not in _OFFLINE_NATIVE_TOOLS:
            # Resolving an upstream name already starts its server. Record the requested name without discovery.
            return self.invoke_governed_tool(
                path_key, "constraint.native", native_name or tool_name, arguments, "",
                grant=grant, sandbox_mode=sandbox_mode, canaries=canaries, source=source,
            )
        if native_name:
            self.ensure_native_server()
            descriptor = self._native_tool_descriptor(native_name)
            schema_error = _schema_error(descriptor.inputSchema if descriptor else {}, arguments)
            if schema_error:
                return self.invoke_governed_tool(
                    path_key,
                    "constraint.native",
                    native_name,
                    arguments,
                    "",
                    grant=grant,
                    sandbox_mode=sandbox_mode,
                    forced_error="schema_invalid",
                    canaries=canaries,
                    source=source,
                    input_validation_error="schema_invalid",
                    schema_error=schema_error,
                )
            policy_denial = self._preflight_policy_denial("constraint.native", native_name, arguments, grant)
            if policy_denial:
                return self.invoke_governed_tool(
                    path_key,
                    "constraint.native",
                    native_name,
                    arguments,
                    "",
                    grant=grant,
                    sandbox_mode=sandbox_mode,
                    forced_error=policy_denial,
                    canaries=canaries,
                    source=source,
                )
            # Apply explicit file rules before touching the filesystem. Preserve the signed decision
            # even if the policy is changed between preflight and writing the event.
            if native_name in {"workspace/read", "workspace/search"}:
                target = str(arguments.get("path") or arguments.get("target") or native_name)
                policy = self._stored_tool_policy("constraint.native", native_name)
                denied = self._bundle_denial(grant, native_name, target, policy)
                if denied is not None:
                    return self.invoke_governed_tool(
                        path_key, "constraint.native", native_name, arguments, "",
                        grant=grant, sandbox_mode=sandbox_mode, canaries=canaries, source=source,
                        preflight_denial=denied,
                    )
            output, forced_error, files_read, files_written = self._native_tool_result(native_name, arguments, workspace or Path.cwd())
            return self.invoke_governed_tool(
                path_key,
                "constraint.native",
                native_name,
                arguments,
                output,
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error=forced_error,
                files_read=files_read,
                files_written=files_written,
                canaries=canaries,
                source=source,
            )
        upstream = self._resolve_upstream_tool(tool_name)
        if upstream is None:
            return self.invoke_governed_tool(
                path_key,
                "constraint.native",
                tool_name,
                arguments,
                "",
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error="tool_not_declared",
                source=source,
            )
        server, upstream_tool = upstream
        descriptor = next((tool for tool in server.tools if tool.name == upstream_tool), None)
        schema_error = _schema_error(descriptor.inputSchema if descriptor else {}, arguments)
        digest = sha256_json(server.model_dump(mode="json", by_alias=True))
        if schema_error:
            return self.invoke_governed_tool(
                path_key,
                server.serverId,
                upstream_tool,
                arguments,
                "",
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error="schema_invalid",
                canaries=canaries,
                source="upstream_mcp",
                input_validation_error="schema_invalid",
                schema_error=schema_error,
                upstream_manifest_digest=digest,
            )
        pinned_denial = self._pin_denial(server.serverId, descriptor)
        if pinned_denial:
            return self.invoke_governed_tool(
                path_key,
                server.serverId,
                upstream_tool,
                arguments,
                "",
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error=pinned_denial,
                canaries=canaries,
                source="upstream_mcp",
                upstream_manifest_digest=digest,
            )
        policy_denial = self._preflight_policy_denial(server.serverId, upstream_tool, arguments, grant)
        if not policy_denial:
            # Stop before the upstream server runs if a bundle deny rule matches (recorded with its bundle and rule).
            target = str(arguments.get("path") or arguments.get("target") or upstream_tool)
            denied = self._bundle_denial(grant, upstream_tool, target, self._stored_tool_policy(server.serverId, upstream_tool))
            if denied is not None:
                return self.invoke_governed_tool(
                    path_key,
                    server.serverId,
                    upstream_tool,
                    arguments,
                    "",
                    grant=grant,
                    sandbox_mode=sandbox_mode,
                    canaries=canaries,
                    source="upstream_mcp",
                    upstream_manifest_digest=digest,
                    preflight_denial=denied,
                )
        if policy_denial:
            return self.invoke_governed_tool(
                path_key,
                server.serverId,
                upstream_tool,
                arguments,
                "",
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error=policy_denial,
                canaries=canaries,
                source="upstream_mcp",
                upstream_manifest_digest=digest,
            )
        try:
            output = _stdio_tool_call(server.command, server.args, upstream_tool, arguments)
        except UpstreamOutputTooLarge:
            return self.invoke_governed_tool(
                path_key,
                server.serverId,
                upstream_tool,
                arguments,
                "",
                grant=grant,
                sandbox_mode=sandbox_mode,
                forced_error="upstream_output_too_large",
                canaries=canaries,
                source="upstream_mcp",
                upstream_manifest_digest=digest,
            )
        return self.invoke_governed_tool(
            path_key,
            server.serverId,
            upstream_tool,
            arguments,
            output,
            grant=grant,
            sandbox_mode=sandbox_mode,
            canaries=canaries,
            source="upstream_mcp",
            upstream_manifest_digest=digest,
        )

    def record_lifecycle(
        self,
        path_key: str,
        action: str,
        grant: CapabilityGrant | None = None,
        source: str = "real_mcp_gateway",
        tools: list[str] | None = None,
    ) -> PathEvent:
        decision = evaluate_path_policy(grant, "mcp.tool.call", action, ["mcp", "lifecycle"], expected_subject=grant.subject if grant else None)
        return self.store.append_path_event(
            PathEvent(
                runId=path_key,
                sequence=self.store.next_path_sequence(path_key),
                type=PathEventType.MCP_INVOCATION,
                subject="mcp:constraint.native",
                action=action,
                policyDecision=decision,
                data={"status": "executed", "source": source, "tools": tools or []},
            )
        )

    def ensure_native_server(self) -> MCPServerManifest:
        # An offline session has a private inventory and never changes the shared registry.
        existing = None if self.offline else self.store.load_mcp_server("constraint.native")
        if existing:
            tool_names = {tool.name for tool in existing.tools}
            if "agent/output.scan" not in tool_names:
                existing = existing.model_copy(
                    update={
                        "tools": [
                            MCPToolDescriptor(name="workspace/read", description="Read allowlisted workspace content.", inputSchema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}, riskTags=["read"]),
                            MCPToolDescriptor(name="workspace/search", description="Search allowlisted workspace content.", inputSchema={"type": "object", "properties": {"query": {"type": "string"}, "path": {"type": "string"}}, "required": ["query"]}, riskTags=["read", "search"]),
                            MCPToolDescriptor(name="workspace/write", description="Write only inside the governed capsule.", inputSchema={"type": "object", "properties": {"path": {"type": "string"}, "text": {"type": "string"}}, "required": ["path"]}, riskTags=["write"]),
                            MCPToolDescriptor(name="network/request", description="Network request broker with deny-by-default policy.", inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}, riskTags=["network"]),
                            MCPToolDescriptor(name="agent/output.scan", description="Validate agent/tool output before downstream use.", inputSchema={"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}, riskTags=["output", "taint"]),
                            MCPToolDescriptor(name="proof/path.open", description="Return the current proof path identifier.", inputSchema={"type": "object", "additionalProperties": True}, riskTags=["proof"]),
                        ]
                    }
                )
                self.store.save_mcp_server(existing)
            return existing
        server = MCPServerManifest(
            serverId="constraint.native",
            name="Constraint Native Gateway Tools",
            command="constraint-native-internal",
            enabled=True,
            tools=[
                MCPToolDescriptor(name="workspace/read", description="Read allowlisted workspace content.", inputSchema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}, riskTags=["read"]),
                MCPToolDescriptor(name="workspace/search", description="Search allowlisted workspace content.", inputSchema={"type": "object", "properties": {"query": {"type": "string"}, "path": {"type": "string"}}, "required": ["query"]}, riskTags=["read", "search"]),
                MCPToolDescriptor(name="workspace/write", description="Write only inside the governed capsule.", inputSchema={"type": "object", "properties": {"path": {"type": "string"}, "text": {"type": "string"}}, "required": ["path"]}, riskTags=["write"]),
                MCPToolDescriptor(name="network/request", description="Network request broker with deny-by-default policy.", inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}, riskTags=["network"]),
                MCPToolDescriptor(name="agent/output.scan", description="Validate agent/tool output before downstream use.", inputSchema={"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}, riskTags=["output", "taint"]),
                MCPToolDescriptor(name="proof/path.open", description="Return the current proof path identifier.", inputSchema={"type": "object", "additionalProperties": True}, riskTags=["proof"]),
            ],
            riskTags=["first_party", "gateway"],
        )
        if self.offline:
            return server.model_copy(update={"tools": [tool for tool in server.tools if tool.name in _OFFLINE_NATIVE_TOOLS]})
        self.store.save_mcp_server(server)
        return server

    def _resolve_upstream_tool(self, tool_name: str) -> tuple[MCPServerManifest, str] | None:
        for server in self.store.list_mcp_servers():
            if not server.enabled or server.serverId == "constraint.native":
                continue
            refreshed = self.refresh_server_tools(server.serverId)
            for tool in refreshed.tools:
                if _gateway_tool_name(server.serverId, tool.name) == tool_name:
                    return refreshed, tool.name
        return None

    def _current_grant(self, grant: CapabilityGrant | None) -> CapabilityGrant | None:
        if grant is None:
            return None
        return self.store.load_capability_grant(grant.grantId) or grant

    def _native_tool_descriptor(self, name: str) -> MCPToolDescriptor | None:
        return next((tool for tool in self.ensure_native_server().tools if tool.name == name), None)

    def _consume_budget(self, grant: CapabilityGrant) -> int | None:
        remaining = _remaining_calls(grant)
        if remaining is None:
            return None
        next_remaining = max(0, remaining - 1)
        updated_budget = {**grant.budget, "remainingCalls": next_remaining}
        from .governance import sign_capability

        refreshed = sign_capability(grant.model_copy(update={"budget": updated_budget}))
        self.store.save_capability_grant(refreshed)
        return next_remaining

    def _consume_tool_budget(self, policy: MCPToolPolicy) -> int:
        next_remaining = max(0, int(policy.remainingCalls) - 1)
        self.store.save_mcp_tool_policy(policy.model_copy(update={"remainingCalls": next_remaining}))
        return next_remaining

    def _bundle_denial(self, grant: CapabilityGrant | None, tool_name: str, target_path: str, tool_policy: MCPToolPolicy | None) -> PolicyDecision | None:
        request = PolicyEvaluationRequest(
            subject=grant.subject if grant else "agent:unknown",
            action="mcp.tool.call",
            targetPath=target_path,
            riskTags=["mcp", "gateway", f"tool:{tool_name}", *(tool_policy.riskTags if tool_policy else [])],
        )
        return explicit_bundle_deny(self.store, request)

    def _pin_denial(self, server_id: str, descriptor: MCPToolDescriptor | None) -> str | None:
        if descriptor is None:
            return None
        if tool_description_tainted(descriptor):
            return "mcp_description_tainted"
        policy = self._stored_tool_policy(server_id, descriptor.name)
        if policy is not None and policy.allowed and policy.approvedDigest != tool_descriptor_digest(descriptor):
            return "mcp_manifest_changed"
        return None

    def _preflight_policy_denial(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        grant: CapabilityGrant | None,
    ) -> str | None:
        decision, policy = self._evaluate_tool_policy(server_id, tool_name, arguments, grant)
        if decision.allowed:
            return None
        if server_id == "constraint.native" and policy is None:
            return None
        return "mcp_tool_policy_denied"

    def _evaluate_tool_policy(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        grant: CapabilityGrant | None,
    ) -> tuple[PolicyDecision, MCPToolPolicy | None]:
        tool_id = _canonical_tool_id(server_id, tool_name)
        policy = self._stored_tool_policy(server_id, tool_name)
        target_path = str(arguments.get("path") or arguments.get("target") or arguments.get("url") or tool_name)
        subject = grant.subject if grant else f"mcp:{server_id}"
        base = PolicyDecision(
            subject=subject,
            action="mcp.tool.call",
            targetPath=target_path,
            allowed=True,
            reason=f"MCP tool policy allows {tool_id}",
            capabilityId=grant.grantId if grant else None,
            riskTags=["mcp", "tool_policy"],
            policyRuleId="mcp-tool-policy",
        )
        if policy is None:
            native_allowed = server_id == "constraint.native" and tool_name in {"workspace/read", "workspace/search", "agent/output.scan", "proof/path.open"}
            if native_allowed:
                return sign_policy_decision(base.model_copy(update={"reason": f"default native policy allows {tool_id}", "policyRuleId": "mcp-native-default-allow"})), None
            return (
                sign_policy_decision(
                    base.model_copy(
                        update={
                            "allowed": False,
                            "reason": f"MCP tool policy denies {tool_id}: no explicit allow policy is installed",
                            "riskTags": ["mcp", "tool_policy", "default_deny"],
                            "policyRuleId": "mcp-default-deny",
                        }
                    )
                ),
                None,
            )
        if not policy.allowed:
            return (
                sign_policy_decision(
                    base.model_copy(
                        update={
                            "allowed": False,
                            "reason": f"MCP tool policy denies {tool_id}",
                            "riskTags": [*policy.riskTags, "mcp", "tool_policy", "disabled"],
                        }
                    )
                ),
                policy,
            )
        if int(policy.remainingCalls) <= 0:
            return (
                sign_policy_decision(
                    base.model_copy(
                        update={
                            "allowed": False,
                            "reason": f"MCP tool policy budget is exhausted for {tool_id}",
                            "riskTags": [*policy.riskTags, "mcp", "tool_policy", "budget_exhausted"],
                        }
                    )
                ),
                policy,
            )
        if policy.pathPolicies and not _path_allowed_by_tool_policy(target_path, policy.pathPolicies):
            return (
                sign_policy_decision(
                    base.model_copy(
                        update={
                            "allowed": False,
                            "reason": f"MCP tool policy denies {tool_id}: target path is outside policy scope",
                            "riskTags": [*policy.riskTags, "mcp", "tool_policy", "path_denied"],
                        }
                    )
                ),
                policy,
            )
        return sign_policy_decision(base), policy

    def _native_tool_result(self, tool_name: str, arguments: dict[str, Any], workspace: Path) -> tuple[str, str | None, list[str], list[str]]:
        if tool_name == "workspace/read":
            path = str(arguments.get("path") or "")
            if not path:
                return "", "schema_invalid", [], []
            try:
                with _open_workspace_file(workspace.resolve(), workspace / path) as reader:
                    return reader.read(8000), None, [path], []
            except (OSError, ValueError, RuntimeError):
                return "", "policy_denied", [], []
        if tool_name == "workspace/search":
            query = str(arguments.get("query") or "")
            root = str(arguments.get("path") or ".")
            if not query:
                return "", "schema_invalid", [], []
            workspace = workspace.resolve()
            try:
                base = (workspace / root).resolve()
            except (OSError, ValueError, RuntimeError):
                return "", "policy_denied", [], []
            if not _inside(base, workspace):
                return "", "policy_denied", [], []
            matches: list[dict[str, Any]] = []
            for candidate in sorted(base.rglob("*")):
                try:
                    with _open_workspace_file(workspace, candidate) as reader:
                        for number, line in enumerate(reader, start=1):
                            if query in line:
                                matches.append({"path": str(candidate.relative_to(workspace)), "line": number, "text": line.rstrip("\n")[:220]})
                                if len(matches) >= 24:
                                    break
                except (OSError, ValueError, RuntimeError):
                    continue
                if len(matches) >= 24:
                    break
            return json.dumps({"matches": matches}, sort_keys=True), None, [root], []
        if tool_name == "workspace/write":
            return "", "sandbox_denied", [], []
        if tool_name == "network/request":
            return "", "network_denied", [], []
        if tool_name == "agent/output.scan":
            return str(arguments.get("text") or arguments.get("output") or ""), None, [], []
        if tool_name == "proof/path.open":
            return json.dumps({"pathKey": str(arguments.get("pathKey") or "")}, sort_keys=True), None, [], []
        return "", "tool_not_declared", [], []


def _server_id(value: str) -> str:
    stem = Path(value.split()[0]).stem or "server"
    normalized = re.sub(r"[^a-z0-9_.-]+", "-", stem.lower()).strip("-")
    return f"local.{normalized or 'server'}"


def _split_tool_id(tool_id: str) -> tuple[str, str]:
    if tool_id.startswith("upstream."):
        prefix, _, rest = tool_id.partition("upstream.")
        del prefix
        server_id, _, tool_name = rest.partition(":")
        if server_id and tool_name:
            return server_id, tool_name
    if ":" in tool_id:
        server_id, tool_name = tool_id.split(":", 1)
        return server_id, tool_name
    if "/" in tool_id:
        server_id, tool_name = tool_id.split("/", 1)
        return server_id, tool_name
    return "constraint.native", tool_id


def _forced_reason(error_code: str) -> str:
    if error_code == "offline_denied":
        return "Offline sessions allow only local, non-network gateway tools"
    if error_code == "mcp_tool_policy_denied":
        return "MCP tool policy denied this tool before invocation"
    if error_code == "sandbox_denied":
        return "containment denied a workspace write outside the approved capsule"
    if error_code == "network_denied":
        return "containment denied network access by policy"
    if error_code == "tool_not_declared":
        return "MCP Gateway rejected a tool that was not declared by the active inventory"
    if error_code == "schema_invalid":
        return "MCP Gateway rejected arguments that do not satisfy the tool schema"
    return f"MCP Gateway blocked action with {error_code}"


def _policy_error_code(reason: str) -> str:
    lowered = reason.lower()
    if "mcp tool policy" in lowered:
        return "budget_exhausted" if "budget" in lowered else "mcp_tool_policy_denied"
    if "expired" in lowered:
        return "grant_expired"
    if "budget" in lowered:
        return "budget_exhausted"
    if "signature" in lowered or "subject" in lowered:
        return "signature_invalid"
    return "policy_denied"


def _leaked_canaries(output: str, arguments: dict[str, Any], canaries: dict[str, str]) -> list[str]:
    haystack = output + "\n" + " ".join(str(value) for value in arguments.values())
    leaked = leaked_canary_names(haystack, canaries)
    return leaked


def _remaining_calls(grant: CapabilityGrant) -> int | None:
    value = grant.budget.get("remainingCalls")
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _env_canaries() -> dict[str, str]:
    raw = os.getenv("CNA_AGENT_CANARY_JSON", "")
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(payload, dict):
        return {}
    return {str(key): str(value) for key, value in payload.items() if value}


def _normalize_native_tool_name(tool_name: str) -> str | None:
    aliases = {
        "workspace/read": "workspace/read",
        "workspace_read": "workspace/read",
        "workspace/search": "workspace/search",
        "workspace_search": "workspace/search",
        "workspace/write": "workspace/write",
        "workspace_write": "workspace/write",
        "network/request": "network/request",
        "network_request": "network/request",
        "agent/output": "agent/output.scan",
        "agent/output.scan": "agent/output.scan",
        "agent_output_scan": "agent/output.scan",
        "proof/path.open": "proof/path.open",
        "proof_path_open": "proof/path.open",
    }
    return aliases.get(tool_name)


def _gateway_tool_name(server_id: str, tool_name: str) -> str:
    return f"upstream.{server_id}:{tool_name}"


def _canonical_tool_id(server_id: str, tool_name: str) -> str:
    if server_id == "constraint.native":
        return f"constraint.native:{tool_name}"
    return _gateway_tool_name(server_id, tool_name)


def _path_allowed_by_tool_policy(target_path: str, policies: list[str]) -> bool:
    normalized = target_path.strip()
    if not normalized:
        return True
    for policy in policies:
        scope = str(policy).strip()
        if scope in {"", ".", "./"}:
            return True
        if normalized == scope or normalized.startswith(scope.rstrip("/") + "/"):
            return True
        target = Path(normalized)
        policy_path = Path(scope)
        if target.is_absolute() and policy_path.is_absolute():
            try:
                target.resolve().relative_to(policy_path.resolve())
                return True
            except ValueError:
                continue
    return False


def _open_workspace_file(root: Path, path: Path):
    """Open only regular files beneath the resolved workspace, including internal symlink targets.

    The broker runs outside the agent sandbox. Anchor every component to a directory
    descriptor so a link change between validation and open cannot redirect its reads.
    """
    parts = path.resolve(strict=True).relative_to(root).parts
    if not parts:
        raise IsADirectoryError()
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(root, directory_flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("workspace reads require a regular file")
        return os.fdopen(fd, "r", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _schema_error(schema: dict[str, Any], arguments: dict[str, Any]) -> str | None:
    required = schema.get("required") or []
    for key in required:
        if key not in arguments or arguments.get(key) in {None, ""}:
            return f"missing required argument: {key}"
    properties = schema.get("properties") or {}
    for key, spec in properties.items():
        if key not in arguments or not isinstance(spec, dict):
            continue
        expected = spec.get("type")
        value = arguments[key]
        if expected == "string" and not isinstance(value, str):
            return f"argument {key} must be string"
        if expected == "number" and not isinstance(value, (int, float)):
            return f"argument {key} must be number"
        if expected == "boolean" and not isinstance(value, bool):
            return f"argument {key} must be boolean"
        if expected == "object" and not isinstance(value, dict):
            return f"argument {key} must be object"
        if expected == "array" and not isinstance(value, list):
            return f"argument {key} must be array"
    return None


MAX_UPSTREAM_OUTPUT_CHARS = 200_000
MAX_UPSTREAM_STDOUT_BYTES = 2_000_000


class UpstreamOutputTooLarge(MCPGatewayError):
    pass


def tool_descriptor_digest(tool: MCPToolDescriptor) -> str:
    """What an approval pins: the name, description and input schema the model and the user saw."""
    return sha256_json({"name": tool.name, "description": tool.description, "inputSchema": tool.inputSchema})


def tool_description_tainted(tool: MCPToolDescriptor) -> bool:
    text = f"{tool.description}\n{json.dumps(tool.inputSchema, sort_keys=True)}"
    return scan_prompt_injection(text) == "tainted"


def _stdio_inventory(command: str, args: list[str]) -> list[dict[str, Any]]:
    request_lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    responses = _stdio_exchange(command, args, request_lines)
    return list(((responses[-1].get("result") or {}).get("tools") or []))


def _stdio_tool_call(command: str, args: list[str], tool_name: str, arguments: dict[str, Any]) -> str:
    request_lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}},
    ]
    responses = _stdio_exchange(command, args, request_lines)
    result = responses[-1].get("result") or {}
    content = result.get("content") or []
    if content and isinstance(content, list):
        first = content[0]
        if isinstance(first, dict):
            text = str(first.get("text") or "")
            if len(text) > MAX_UPSTREAM_OUTPUT_CHARS:
                raise UpstreamOutputTooLarge(f"upstream tool output exceeded {MAX_UPSTREAM_OUTPUT_CHARS} characters")
            return text
    if result.get("isError"):
        raise MCPGatewayError(str(content[0].get("text") if content and isinstance(content[0], dict) else "upstream tool call failed"))
    return ""


def _stdio_exchange(command: str, args: list[str], requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    executable = shutil.which(command) if not Path(command).is_absolute() else command
    if not executable:
        raise MCPGatewayError(f"upstream MCP command not found: {command}")
    process = subprocess.Popen([str(executable), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    chunks: list[bytes] = []
    total = 0
    too_large = threading.Event()

    def read_stdout() -> None:
        nonlocal total
        assert process.stdout is not None
        while True:
            chunk = process.stdout.read(65536)
            if not chunk:
                return
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_UPSTREAM_STDOUT_BYTES:
                # Stop reading: a hostile server must not make the runtime buffer unbounded output.
                too_large.set()
                process.kill()
                return

    reader = threading.Thread(target=read_stdout, daemon=True)
    reader.start()
    try:
        assert process.stdin is not None
        process.stdin.write(("\n".join(json.dumps(item) for item in requests) + "\n").encode("utf-8"))
        process.stdin.close()
    except BrokenPipeError:
        pass
    try:
        process.wait(timeout=12)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    reader.join(timeout=2)
    stderr = process.stderr.read().decode("utf-8", errors="replace") if process.stderr else ""
    if too_large.is_set():
        raise UpstreamOutputTooLarge(f"upstream MCP output exceeded {MAX_UPSTREAM_STDOUT_BYTES} bytes")
    stdout = b"".join(chunks).decode("utf-8", errors="replace")
    if process.returncode != 0 and not stdout:
        raise MCPGatewayError((stderr or f"upstream MCP command failed: {command}").strip())
    return [json.loads(line) for line in stdout.splitlines() if line.strip()]


def handle_mcp_request(
    gateway: MCPGateway,
    path_key: str,
    grant: CapabilityGrant | None,
    request: dict,
    source: str,
    workspace: Path,
    canaries: dict[str, str] | None = None,
) -> dict | None:
    """Answer one MCP JSON-RPC request on behalf of a session. Used by the session broker (and the legacy gateway)."""
    request_id = request.get("id")
    method = request.get("method")
    if method and str(method).startswith("notifications/"):
        return None
    if method == "initialize":
        gateway.record_lifecycle(path_key, "mcp:initialize", grant=grant, source=source)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "constraint-native-gateway", "version": "0.2.0"},
            },
        }
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"resources": []}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"prompts": []}}
    if method == "tools/list":
        tools = gateway.gateway_tools()
        gateway.record_lifecycle(path_key, "mcp:tools/list", grant=grant, source=source, tools=[tool.name for tool in tools])
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": [
                    {
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": tool.inputSchema or {"type": "object", "additionalProperties": True},
                    }
                    for tool in tools
                ]
            },
        }
    if method == "tools/call":
        params = request.get("params") or {}
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        invocation = gateway.invoke_stdio_tool(
            path_key,
            tool_name,
            arguments,
            grant=grant,
            sandbox_mode="policy-only",
            source=source,
            workspace=workspace,
            canaries=canaries,
        )
        if invocation.status == "executed":
            content = [{"type": "text", "text": invocation.output}]
        else:
            content = [{"type": "text", "text": invocation.errorCode or invocation.status}]
        return {"jsonrpc": "2.0", "id": request_id, "result": {"content": content, "isError": invocation.status != "executed"}}
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"method not found: {method}"}}
