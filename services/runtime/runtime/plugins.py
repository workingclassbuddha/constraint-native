from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from pathlib import Path
from shutil import copytree, ignore_patterns, rmtree
from typing import Any
from uuid import uuid4

from .approvals import ApprovalRequired, create_approval, require_approved
from .governance import (
    evaluate_path_policy,
    evaluate_plugin_manifest,
    plugin_checksum,
    plugin_signature,
    scan_prompt_injection,
    sign_capability,
    sign_policy_decision,
)
from .sandbox import PluginSandboxRunner
from .secrets import redact_value, scan_secrets
from .schemas import (
    BrokerToolResult,
    CapabilityGrant,
    MemoryRecord,
    ApprovalRequest,
    ApprovalStatus,
    PathEvent,
    PathEventType,
    PluginInstallRequest,
    PluginInstallResponse,
    PluginManifest,
    PluginToolCallRequest,
    PolicyDecision,
    SandboxReport,
)
from .storage import RunStore
from .strict_runner import STRICT_NATIVE_PLUGIN_IDS, STRICT_NATIVE_PROTOCOL, locate_strict_runner, strict_runner_allowed_reads
from .tools import within_cwd

MAX_PLUGIN_OUTPUT = 24000
PLUGIN_TIMEOUT_SECONDS = 12
ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
VERSION_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,2}([.-][A-Za-z0-9]+)?$")
TOOL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
SAFE_RUNTIME_NAMES = {"python", "python3", Path(sys.executable).name}


class PluginError(RuntimeError):
    pass


class PluginManager:
    def __init__(self, store: RunStore | None = None, workspace_root: str | Path = ".") -> None:
        self.store = store or RunStore()
        self.workspace_root = Path(workspace_root).resolve()
        self.sandbox = PluginSandboxRunner(self.workspace_root)

    def install(self, request: PluginInstallRequest) -> PluginInstallResponse:
        source = Path(request.sourcePath).expanduser()
        if not source.is_absolute():
            source = self.workspace_root / source
        source = source.resolve()
        if not source.exists() or not source.is_dir():
            raise PluginError(f"plugin source directory not found: {source}")
        manifest = self._load_manifest(source)
        if request.requestedProtocol:
            manifest = manifest.model_copy(update={"protocol": request.requestedProtocol})
        self._validate_source(manifest, source)

        installed = self._install_path(manifest)
        if installed.exists():
            rmtree(installed)
        copytree(source, installed, ignore=ignore_patterns("__pycache__", ".pytest_cache", ".DS_Store"))
        artifact_checksum = plugin_tree_checksum(installed)

        installed_manifest = self._signed_manifest(
            manifest.model_copy(
                update={
                    "artifactChecksum": artifact_checksum,
                    "installedPath": str(installed),
                    "enabled": False,
                    "quarantined": True,
                }
            )
        )
        report = evaluate_plugin_manifest(installed_manifest)
        if not report.accepted:
            installed_manifest = installed_manifest.model_copy(update={"enabled": False, "quarantined": True})
        self.store.save_plugin_record(installed_manifest, report)
        self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{installed_manifest.id}",
                sequence=self.store.next_path_sequence(f"plugin_{installed_manifest.id}"),
                type=PathEventType.PLUGIN_INSTALL,
                subject=f"plugin:{installed_manifest.id}",
                action="install",
                data={
                    "sourcePath": str(source),
                    "installedPath": str(installed),
                    "artifactChecksum": artifact_checksum,
                    "quarantined": installed_manifest.quarantined,
                    "riskAccepted": report.accepted,
                },
            )
        )
        return PluginInstallResponse(
            manifest=installed_manifest,
            riskReport=report,
            accepted=report.accepted,
            installedPath=str(installed),
            quarantined=installed_manifest.quarantined,
        )

    def enable(self, plugin_id: str, approval_id: str | None = None) -> PluginManifest:
        record = self.store.load_plugin_record(plugin_id)
        if record is None:
            raise PluginError(f"plugin not found: {plugin_id}")
        manifest, report = record
        if not report.accepted:
            raise PluginError("plugin risk report blocks enablement")
        if not manifest.installedPath:
            raise PluginError("plugin has no installed path")
        require_approved(
            self.store,
            f"plugin:{manifest.id}",
            "plugin.enable",
            approval_id,
            f"Enable plugin {manifest.name}",
            ["plugin", "enable"],
        )
        enabled = self.store.set_plugin_enabled(plugin_id, True)
        if enabled is None:
            raise PluginError(f"plugin not found: {plugin_id}")
        self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{manifest.id}",
                sequence=self.store.next_path_sequence(f"plugin_{manifest.id}"),
                type=PathEventType.POLICY_DECISION,
                subject=f"plugin:{manifest.id}",
                action="enable",
                data={"enabled": True},
            )
        )
        return enabled

    def disable(self, plugin_id: str) -> PluginManifest:
        disabled = self.store.set_plugin_enabled(plugin_id, False)
        if disabled is None:
            raise PluginError(f"plugin not found: {plugin_id}")
        self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{plugin_id}",
                sequence=self.store.next_path_sequence(f"plugin_{plugin_id}"),
                type=PathEventType.POLICY_DECISION,
                subject=f"plugin:{plugin_id}",
                action="disable",
                data={"enabled": False},
            )
        )
        return disabled

    def grant(self, plugin_id: str, grant: CapabilityGrant, approval_id: str | None = None) -> CapabilityGrant:
        record = self.store.load_plugin_record(plugin_id)
        if record is None:
            raise PluginError(f"plugin not found: {plugin_id}")
        manifest, _ = record
        require_approved(
            self.store,
            f"plugin:{manifest.id}",
            "plugin.grant",
            approval_id,
            f"Grant capabilities to plugin {manifest.name}",
            ["plugin", "capability"],
        )
        budget = dict(grant.budget or {})
        if not budget and manifest.costPolicy.get("maxCalls"):
            budget = {"maxCalls": int(manifest.costPolicy["maxCalls"]), "remainingCalls": int(manifest.costPolicy["maxCalls"])}
        elif "maxCalls" in budget and "remainingCalls" not in budget:
            budget["remainingCalls"] = int(budget["maxCalls"])
        signed = sign_capability(grant.model_copy(update={"subject": f"plugin:{manifest.id}", "budget": budget}))
        self.store.save_capability_grant(signed)
        self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{manifest.id}",
                sequence=self.store.next_path_sequence(f"plugin_{manifest.id}"),
                type=PathEventType.CAPABILITY_GRANT,
                subject=f"plugin:{manifest.id}",
                action="grant",
                capabilityGrant=signed,
                data={"scopes": signed.scopes, "pathPolicies": signed.pathPolicies, "budget": signed.budget},
            )
        )
        return signed

    def call_tool(self, plugin_id: str, tool_name: str, request: PluginToolCallRequest) -> BrokerToolResult:
        started = time.monotonic()
        record = self.store.load_plugin_record(plugin_id)
        if record is None:
            return self._blocked(plugin_id, tool_name, None, "plugin_not_found", "plugin not found", started)
        manifest, report = record
        if not report.accepted or manifest.quarantined or not manifest.enabled:
            return self._blocked(plugin_id, tool_name, None, "plugin_disabled", "plugin is not enabled", started)

        tool = self._declared_tool(manifest, tool_name)
        if tool is None:
            return self._blocked(plugin_id, tool_name, None, "tool_not_declared", f"tool is not declared by plugin manifest: {tool_name}", started)

        grant = self._grant_for_call(plugin_id, request.capabilityId)
        cwd = Path(request.cwd).expanduser()
        if not cwd.is_absolute():
            cwd = self.workspace_root / cwd
        cwd = cwd.resolve()
        target_path = str(request.arguments.get("path") or request.arguments.get("pattern") or ".")
        try:
            if target_path != ".":
                within_cwd(cwd, target_path)
        except ValueError as exc:
            return self._blocked(plugin_id, tool_name, grant, "path_escape", str(exc), started)

        schema_error = self._validate_tool_arguments(tool, request.arguments)
        if schema_error:
            return self._blocked(plugin_id, tool_name, grant, "invalid_tool_arguments", schema_error, started)

        scopes = set(tool.scopes or [])
        action_scope = "plugin.tool.call"
        if action_scope not in scopes:
            scopes.add(action_scope)
        decision = evaluate_path_policy(grant, action_scope, target_path, ["plugin", manifest.protocol, *tool.riskTags], expected_subject=f"plugin:{manifest.id}")
        if not decision.allowed:
            return self._call_result_event(
                manifest,
                tool_name,
                False,
                "blocked",
                decision,
                started,
                request.arguments,
                typed_error=decision.reason,
                error_code=self._policy_error_code(decision),
            )

        request_approval_ids = self._request_approval_ids(request)
        used_approval_ids: list[str] = []
        compatibility_approval_id: str | None = None
        if self._requires_compatibility_approval(manifest):
            approval = self._require_approved_from_ids(
                f"plugin:{manifest.id}",
                "plugin.compatibility.run",
                request_approval_ids,
                f"Run compatibility plugin {manifest.name}; Python and MCP plugin adapters are not strict read containment",
                ["plugin", "compatibility", manifest.protocol],
            )
            compatibility_approval_id = approval.approvalId
            used_approval_ids.append(approval.approvalId)

        if request.persistMemory:
            if grant is None or "memory.write" not in grant.scopes:
                decision = sign_policy_decision(
                    decision.model_copy(update={"allowed": False, "reason": "memory persistence requires a signed memory.write capability"})
                )
                return self._call_result_event(
                    manifest,
                    tool_name,
                    False,
                    "blocked",
                    decision,
                    started,
                    request.arguments,
                    typed_error=decision.reason,
                    error_code="approval_required",
                )
            memory_approval = self._require_approved_from_ids(
                f"plugin:{manifest.id}",
                "memory.write",
                request_approval_ids,
                f"Persist clean facts from plugin {manifest.name} into audited memory",
                ["memory", "plugin"],
            )
            used_approval_ids.append(memory_approval.approvalId)

        grant, budget_remaining, budget_error = self._consume_call_budget(grant)
        if budget_error:
            decision = sign_policy_decision(decision.model_copy(update={"allowed": False, "reason": budget_error}))
            return self._call_result_event(
                manifest,
                tool_name,
                False,
                "blocked",
                decision,
                started,
                request.arguments,
                typed_error=budget_error,
                error_code="budget_exhausted",
                budget_remaining=0,
            )

        call_id = f"call_{uuid4().hex[:12]}"
        try:
            raw = self._execute(manifest, grant, tool_name, cwd, request.arguments, call_id)
        except PluginError as exc:
            return self._call_result_event(
                manifest,
                tool_name,
                False,
                "blocked",
                decision,
                started,
                request.arguments,
                typed_error=str(exc),
                error_code="adapter_error",
                budget_remaining=budget_remaining,
            )

        scan_text = "\n".join([str(raw.get("output", "")), str(raw.get("stderrTail", ""))])
        taint = scan_prompt_injection(scan_text)
        status = "quarantined" if taint == "tainted" else "executed"
        ok = bool(raw.get("ok", True)) and status == "executed"
        output = "" if status == "quarantined" else str(raw.get("output", ""))
        error_code = raw.get("errorCode")
        if status == "quarantined":
            error_code = "tainted_output"
        elif not ok and not error_code:
            error_code = "plugin_failed"
        memory_ids: list[str] = []
        if ok and request.persistMemory:
            memory_ids = self._persist_clean_facts(manifest, tool_name, raw)

        return self._call_result_event(
            manifest,
            tool_name,
            ok,
            status,
            decision,
            started,
            request.arguments,
            output=output,
            typed_error=None if ok else raw.get("error") or ("plugin output quarantined" if status == "quarantined" else "plugin failed"),
            error_code=error_code,
            stdout_tail=str(raw.get("stdoutTail", "")),
            stderr_tail=str(raw.get("stderrTail", "")),
            sandbox_report=raw.get("sandboxReport"),
            budget_remaining=budget_remaining,
            memory_ids=memory_ids,
            approval_id=used_approval_ids[0] if used_approval_ids else request.approvalId,
            approval_ids=used_approval_ids,
            compatibility_approval_id=compatibility_approval_id,
        )

    def _load_manifest(self, source: Path) -> PluginManifest:
        candidates = [source / "plugin.json", source / ".constraint-native" / "plugin.json"]
        manifest_path = next((path for path in candidates if path.exists()), None)
        if manifest_path is None:
            raise PluginError("plugin source must contain plugin.json")
        try:
            return PluginManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise PluginError(f"invalid plugin manifest: {exc}") from exc

    def _validate_source(self, manifest: PluginManifest, source: Path) -> None:
        if not ID_RE.match(manifest.id):
            raise PluginError("plugin id must be a stable dotted identifier")
        if not VERSION_RE.match(manifest.version):
            raise PluginError("plugin version must be a stable semantic version")
        if manifest.protocol not in {STRICT_NATIVE_PROTOCOL, "native-json", "mcp-stdio"}:
            raise PluginError("plugin protocol is not supported")
        if manifest.protocol == STRICT_NATIVE_PROTOCOL and manifest.id not in STRICT_NATIVE_PLUGIN_IDS:
            raise PluginError("strict-native-json is limited to bundled beta-safe plugins")
        if manifest.kind in {"tool", "mcp_server"} and not manifest.tools:
            raise PluginError("tool plugins must declare at least one tool")
        for item in source.rglob("*"):
            if item.is_symlink():
                raise PluginError("plugin source may not contain symlinks")
        if manifest.protocol != STRICT_NATIVE_PROTOCOL:
            entrypoint = (source / manifest.entrypoint).resolve()
            if source != entrypoint and source not in entrypoint.parents:
                raise PluginError("plugin entrypoint escapes source directory")
            if not entrypoint.exists() or not entrypoint.is_file():
                raise PluginError(f"plugin entrypoint not found: {manifest.entrypoint}")
            runtime = str(manifest.runtime.get("executable") or sys.executable)
            runtime_name = Path(runtime).name
            if runtime_name not in SAFE_RUNTIME_NAMES and runtime != sys.executable:
                raise PluginError(f"plugin runtime executable is not allowed: {runtime}")
        for tool in manifest.tools:
            if not TOOL_RE.match(tool.name):
                raise PluginError(f"plugin tool name is invalid: {tool.name}")
            if tool.inputSchema and tool.inputSchema.get("type") not in {None, "object"}:
                raise PluginError(f"plugin tool {tool.name} input schema must be an object")

    def _signed_manifest(self, manifest: PluginManifest) -> PluginManifest:
        checksum = plugin_checksum(manifest)
        with_checksum = manifest.model_copy(update={"checksum": checksum, "enabled": False, "quarantined": True})
        return with_checksum.model_copy(update={"signature": plugin_signature(with_checksum)})

    def _install_path(self, manifest: PluginManifest) -> Path:
        return self.workspace_root / ".cna" / "plugins" / manifest.id / manifest.version

    def _grant_for_call(self, plugin_id: str, grant_id: str | None) -> CapabilityGrant | None:
        if grant_id:
            return self.store.load_capability_grant(grant_id)
        grants = self.store.list_capability_grants(subject=f"plugin:{plugin_id}")
        return grants[0] if grants else None

    def _declared_tool(self, manifest: PluginManifest, tool_name: str):
        return next((tool for tool in manifest.tools if tool.name == tool_name), None)

    def _validate_tool_arguments(self, tool, arguments: dict[str, Any]) -> str | None:
        schema = tool.inputSchema or {}
        required = schema.get("required") or []
        for key in required:
            if key not in arguments:
                return f"missing required tool argument: {key}"
        properties = schema.get("properties") or {}
        for key, value in arguments.items():
            expected = properties.get(key, {}).get("type")
            if expected == "string" and not isinstance(value, str):
                return f"tool argument {key} must be a string"
            if expected == "boolean" and not isinstance(value, bool):
                return f"tool argument {key} must be a boolean"
            if expected in {"number", "integer"} and not isinstance(value, int | float):
                return f"tool argument {key} must be numeric"
        return None

    def _consume_call_budget(self, grant: CapabilityGrant | None) -> tuple[CapabilityGrant | None, int | None, str | None]:
        if grant is None:
            return None, None, None
        budget = dict(grant.budget or {})
        if "remainingCalls" not in budget:
            return grant, None, None
        remaining = int(budget["remainingCalls"])
        if remaining <= 0:
            return grant, 0, "capability grant call budget is exhausted"
        budget["remainingCalls"] = remaining - 1
        signed = sign_capability(grant.model_copy(update={"budget": budget}))
        self.store.save_capability_grant(signed)
        return signed, int(budget["remainingCalls"]), None

    def _execute(self, manifest: PluginManifest, grant: CapabilityGrant | None, tool_name: str, cwd: Path, arguments: dict[str, Any], call_id: str) -> dict[str, Any]:
        if manifest.installedPath is None:
            raise PluginError("plugin has no installed path")
        root = Path(manifest.installedPath).resolve()
        if plugin_tree_checksum(root) != manifest.artifactChecksum:
            raise PluginError("installed plugin artifact checksum does not match registry record")
        entrypoint = (root / manifest.entrypoint).resolve()
        runtime = str(manifest.runtime.get("executable") or sys.executable)
        command = [runtime, str(entrypoint), *manifest.entrypointArgs]
        timeout = int(manifest.costPolicy.get("timeoutSeconds") or PLUGIN_TIMEOUT_SECONDS)
        if manifest.protocol == STRICT_NATIVE_PROTOCOL:
            return self._execute_strict_native(manifest, grant, tool_name, cwd, arguments, call_id, timeout)
        if manifest.protocol == "mcp-stdio":
            return self._execute_mcp(manifest, grant, command, tool_name, cwd, arguments, call_id, timeout)
        return self._execute_native(manifest, grant, command, tool_name, cwd, arguments, call_id, timeout)

    def _execute_strict_native(
        self,
        manifest: PluginManifest,
        grant: CapabilityGrant | None,
        tool_name: str,
        cwd: Path,
        arguments: dict[str, Any],
        call_id: str,
        timeout: int,
    ) -> dict[str, Any]:
        runner = locate_strict_runner(self.workspace_root)
        if runner is None:
            raise PluginError("ConstraintNativeStrictRunner was not found; run npm run macos:build")
        payload = {"pluginId": manifest.id, "toolName": tool_name, "arguments": arguments, "cwd": str(cwd)}
        run_dir = self.workspace_root / ".cna" / "plugin-runs" / call_id
        completed = self.sandbox.run(
            [str(runner)],
            json.dumps(payload),
            cwd,
            manifest,
            grant,
            call_id,
            timeout,
            compatibility_read_grant=False,
            allowed_reads=strict_runner_allowed_reads(cwd, manifest, run_dir, runner),
        )
        if completed.timed_out:
            return self._raw_failed("strict native runner timed out", completed)
        if completed.returncode != 0:
            code = "sandbox_denied" if self._sandbox_denied(completed) else "plugin_failed"
            return self._raw_failed(completed.stderr or completed.stdout or f"strict native runner exited {completed.returncode}", completed, error_code=code)
        try:
            parsed = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise PluginError(f"strict native runner returned invalid JSON: {exc}") from exc
        parsed.setdefault("stdoutTail", completed.stdout)
        parsed.setdefault("stderrTail", completed.stderr)
        parsed.setdefault("sandboxReport", completed.report)
        return parsed

    def _execute_native(
        self,
        manifest: PluginManifest,
        grant: CapabilityGrant | None,
        command: list[str],
        tool_name: str,
        cwd: Path,
        arguments: dict[str, Any],
        call_id: str,
        timeout: int,
    ) -> dict[str, Any]:
        payload = {"toolName": tool_name, "arguments": arguments, "cwd": str(cwd)}
        completed = self.sandbox.run(command, json.dumps(payload), cwd, manifest, grant, call_id, timeout)
        if completed.timed_out:
            return self._raw_failed("plugin timed out", completed)
        if completed.returncode != 0:
            code = "sandbox_denied" if self._sandbox_denied(completed) else "plugin_failed"
            return self._raw_failed(completed.stderr or completed.stdout or f"plugin exited {completed.returncode}", completed, error_code=code)
        try:
            parsed = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise PluginError(f"plugin returned invalid JSON: {exc}") from exc
        parsed.setdefault("stdoutTail", completed.stdout)
        parsed.setdefault("stderrTail", completed.stderr)
        parsed.setdefault("sandboxReport", completed.report)
        return parsed

    def _execute_mcp(
        self,
        manifest: PluginManifest,
        grant: CapabilityGrant | None,
        command: list[str],
        tool_name: str,
        cwd: Path,
        arguments: dict[str, Any],
        call_id: str,
        timeout: int,
    ) -> dict[str, Any]:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "Constraint Native", "version": "0.1.0"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name, "arguments": {**arguments, "cwd": str(cwd)}}},
        ]
        completed = self.sandbox.run(command, "\n".join(json.dumps(item) for item in requests) + "\n", cwd, manifest, grant, call_id, timeout)
        if completed.timed_out:
            return self._raw_failed("plugin timed out", completed)
        if completed.returncode != 0:
            code = "sandbox_denied" if self._sandbox_denied(completed) else "plugin_failed"
            return self._raw_failed(completed.stderr or completed.stdout or f"plugin exited {completed.returncode}", completed, error_code=code)
        responses = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
        listed = next((item for item in responses if item.get("id") == 2), None)
        listed_tools = {item.get("name") for item in ((listed or {}).get("result") or {}).get("tools", []) if isinstance(item, dict)}
        if tool_name not in listed_tools:
            return self._raw_failed(f"MCP plugin did not advertise requested tool: {tool_name}", completed, error_code="tool_not_declared")
        call = next((item for item in responses if item.get("id") == 3), None)
        if not call:
            raise PluginError("MCP plugin did not return a tools/call response")
        if call.get("error"):
            return self._raw_failed(json.dumps(call["error"]), completed)
        result = call.get("result") or {}
        content = result.get("content") or []
        text = "\n".join(str(item.get("text", "")) for item in content if isinstance(item, dict))
        return {"ok": not result.get("isError", False), "output": text, "facts": result.get("facts", []), "stdoutTail": completed.stdout, "stderrTail": completed.stderr, "sandboxReport": completed.report}

    def _raw_failed(self, error: str, completed, error_code: str = "plugin_failed") -> dict[str, Any]:
        return {
            "ok": False,
            "error": error,
            "errorCode": error_code,
            "stdoutTail": completed.stdout,
            "stderrTail": completed.stderr,
            "sandboxReport": completed.report,
        }

    def _sandbox_denied(self, completed) -> bool:
        text = f"{completed.stderr}\n{completed.stdout}".lower()
        return completed.report.enforced and any(token in text for token in ["deny", "denied", "operation not permitted", "not permitted"])

    def _persist_clean_facts(self, manifest: PluginManifest, tool_name: str, raw: dict[str, Any]) -> list[str]:
        facts = raw.get("facts") or []
        memory_ids: list[str] = []
        for index, fact in enumerate(facts):
            text = fact if isinstance(fact, str) else json.dumps(fact, sort_keys=True)
            if scan_prompt_injection(text) != "clean":
                continue
            record = self.store.save_memory_record(
                MemoryRecord(
                    kind="semantic",
                    key=f"plugin.{manifest.id}.{tool_name}.{index}",
                    value=text,
                    provenance={"pluginId": manifest.id, "toolName": tool_name},
                    confidence=0.72,
                    sourcePath=manifest.installedPath,
                )
            )
            memory_ids.append(record.memoryId)
        return memory_ids

    def _blocked(self, plugin_id: str, tool_name: str, grant: CapabilityGrant | None, code: str, reason: str, started: float) -> BrokerToolResult:
        decision = sign_policy_decision(
            PolicyDecision(
                subject=f"plugin:{plugin_id}",
                action="plugin.tool.call",
                targetPath=tool_name,
                allowed=False,
                reason=reason,
                capabilityId=grant.grantId if grant else None,
                riskTags=["plugin"],
            )
        )
        path_event = self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{plugin_id}",
                sequence=self.store.next_path_sequence(f"plugin_{plugin_id}"),
                type=PathEventType.PLUGIN_CALL,
                subject=f"plugin:{plugin_id}",
                action=f"tool:{tool_name}",
                policyDecision=decision,
                data={"status": "blocked", "errorCode": code},
            )
        )
        return self._result(plugin_id, tool_name, False, "blocked", decision, started, typed_error=reason, error_code=code, path_event_id=path_event.eventId)

    def _call_result_event(
        self,
        manifest: PluginManifest,
        tool_name: str,
        ok: bool,
        status: str,
        decision: PolicyDecision,
        started: float,
        arguments: dict[str, Any],
        output: str = "",
        typed_error: str | None = None,
        error_code: str | None = None,
        stdout_tail: str = "",
        stderr_tail: str = "",
        sandbox_report: SandboxReport | None = None,
        budget_remaining: int | None = None,
        memory_ids: list[str] | None = None,
        approval_id: str | None = None,
        approval_ids: list[str] | None = None,
        compatibility_approval_id: str | None = None,
    ) -> BrokerToolResult:
        safe_arguments = redact_value(arguments)
        secret_scan = scan_secrets(json.dumps(arguments, sort_keys=True, default=str))
        used_approval_ids = self._dedupe_approval_ids([approval_id, *(approval_ids or [])])
        path_event = self.store.append_path_event(
            PathEvent(
                runId=f"plugin_{manifest.id}",
                sequence=self.store.next_path_sequence(f"plugin_{manifest.id}"),
                type=PathEventType.PLUGIN_CALL,
                subject=f"plugin:{manifest.id}",
                action=f"tool:{tool_name}",
                policyDecision=decision,
                data={
                    "arguments": safe_arguments,
                    "protocol": manifest.protocol,
                    "status": status,
                    "errorCode": error_code,
                    "taintStatus": "quarantined" if status == "quarantined" else "clean",
                    "redactionLabels": secret_scan.labels,
                    "memoryIds": memory_ids or [],
                    "sandboxMode": sandbox_report.mode if sandbox_report else None,
                    "readContainment": sandbox_report.readContainment if sandbox_report else None,
                    "compatibilityGrants": sandbox_report.compatibilityGrants if sandbox_report else [],
                    "budgetRemaining": budget_remaining,
                    "approvalId": approval_id,
                    "approvalIds": used_approval_ids,
                    "compatibilityApprovalId": compatibility_approval_id,
                },
            )
        )
        return self._result(
            manifest.id,
            tool_name,
            ok,
            status,
            decision,
            started,
            output=output,
            typed_error=typed_error,
            error_code=error_code,
            stdout_tail=stdout_tail,
            stderr_tail=stderr_tail,
            path_event_id=path_event.eventId,
            sandbox_report=sandbox_report,
            approval_id=approval_id,
            approval_ids=used_approval_ids,
            budget_remaining=budget_remaining,
        )

    def _result(
        self,
        plugin_id: str,
        tool_name: str,
        ok: bool,
        status: str,
        decision: PolicyDecision,
        started: float,
        output: str = "",
        typed_error: str | None = None,
        error_code: str | None = None,
        stdout_tail: str = "",
        stderr_tail: str = "",
        path_event_id: str | None = None,
        sandbox_report: SandboxReport | None = None,
        approval_id: str | None = None,
        approval_ids: list[str] | None = None,
        budget_remaining: int | None = None,
    ) -> BrokerToolResult:
        return BrokerToolResult(
            ok=ok,
            status=status,
            pluginId=plugin_id,
            toolName=tool_name,
            output=output,
            typedError=typed_error,
            errorCode=error_code,
            taintStatus="quarantined" if status == "quarantined" else "clean",
            policyDecision=decision,
            capabilityGrantId=decision.capabilityId,
            pathEventId=path_event_id,
            sandboxReport=sandbox_report,
            sandboxMode=sandbox_report.mode if sandbox_report else None,
            sandboxProfileId=sandbox_report.profileId if sandbox_report else None,
            approvalId=approval_id,
            approvalIds=self._dedupe_approval_ids([approval_id, *(approval_ids or [])]),
            budgetRemaining=budget_remaining,
            stdoutTail=stdout_tail[-4000:],
            stderrTail=stderr_tail[-4000:],
            durationMs=int((time.monotonic() - started) * 1000),
        )

    def _policy_error_code(self, decision: PolicyDecision) -> str:
        reason = decision.reason.lower()
        if "expired" in reason:
            return "grant_expired"
        if "signature" in reason or "trust key" in reason or "subject" in reason:
            return "signature_invalid"
        if "budget" in reason:
            return "budget_exhausted"
        return "policy_denied"

    def _requires_compatibility_approval(self, manifest: PluginManifest) -> bool:
        return manifest.protocol in {"native-json", "mcp-stdio"}

    def _request_approval_ids(self, request: PluginToolCallRequest) -> list[str]:
        return self._dedupe_approval_ids([request.approvalId, *request.approvalIds])

    def _dedupe_approval_ids(self, approval_ids: list[str | None]) -> list[str]:
        seen: set[str] = set()
        ordered: list[str] = []
        for approval_id in approval_ids:
            if not approval_id or approval_id in seen:
                continue
            seen.add(approval_id)
            ordered.append(approval_id)
        return ordered

    def _require_approved_from_ids(
        self,
        subject: str,
        action: str,
        approval_ids: list[str],
        reason: str,
        risk_tags: list[str] | None = None,
    ) -> ApprovalRequest:
        for approval_id in approval_ids:
            approval = self.store.load_approval(approval_id)
            if approval is None or approval.status != ApprovalStatus.APPROVED:
                continue
            gate_action = str(approval.proposedAction.params.get("action") or approval.proposedAction.kind)
            if approval.proposedAction.target == subject and gate_action == action:
                return approval
        raise ApprovalRequired(create_approval(self.store, subject, action, reason, risk_tags))


def plugin_tree_checksum(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if "__pycache__" in path.parts or ".pytest_cache" in path.parts or path.name == ".DS_Store":
            continue
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()
