"""Plugin commands."""

from __future__ import annotations

import argparse
import json

from ..approvals import ApprovalRequired, approval_required_response, approve_immediately
from ..plugins import PluginError, PluginManager
from ..schemas import (
    CapabilityGrant,
    PluginGrantRequest,
    PluginInstallRequest,
    PluginToolCallRequest,
)


from .common import _parse_args



def _plugin(args: argparse.Namespace) -> None:
    manager = PluginManager()
    store = manager.store
    try:
        if args.plugin_command == "install":
            result = manager.install(PluginInstallRequest(sourcePath=args.source_path, requestedProtocol=args.protocol, enableAfterInstall=False))
            payload: dict[str, object] = {"install": result.model_dump(mode="json", by_alias=True)}
            if args.enable:
                approval_id = None
                if args.confirm:
                    approval_id = approve_immediately(store, f"plugin:{result.manifest.id}", "plugin.enable", f"Enable plugin {result.manifest.name}", ["plugin", "enable"]).approvalId
                payload["enabled"] = manager.enable(result.manifest.id, approval_id).model_dump(mode="json", by_alias=True)
            print(json.dumps(payload if args.enable else result.model_dump(mode="json", by_alias=True), indent=2))
        elif args.plugin_command == "list":
            records = store.list_plugin_records()
            print(json.dumps([manifest.model_dump(mode="json", by_alias=True) for manifest, _ in records], indent=2))
        elif args.plugin_command == "enable":
            approval_id = None
            if args.confirm:
                record = store.load_plugin_record(args.plugin_id)
                if record is None:
                    raise PluginError(f"plugin not found: {args.plugin_id}")
                manifest, _ = record
                approval_id = approve_immediately(store, f"plugin:{manifest.id}", "plugin.enable", f"Enable plugin {manifest.name}", ["plugin", "enable"]).approvalId
            print(json.dumps(manager.enable(args.plugin_id, approval_id).model_dump(mode="json", by_alias=True), indent=2))
        elif args.plugin_command == "disable":
            print(json.dumps(manager.disable(args.plugin_id).model_dump(mode="json", by_alias=True), indent=2))
        elif args.plugin_command == "grant":
            request = PluginGrantRequest(scopes=args.scope, pathPolicies=args.path)
            approval_id = None
            if args.confirm:
                record = store.load_plugin_record(args.plugin_id)
                if record is None:
                    raise PluginError(f"plugin not found: {args.plugin_id}")
                manifest, _ = record
                approval_id = approve_immediately(store, f"plugin:{manifest.id}", "plugin.grant", f"Grant capabilities to plugin {manifest.name}", ["plugin", "capability"]).approvalId
            grant = manager.grant(
                args.plugin_id,
                CapabilityGrant(
                    subject=f"plugin:{args.plugin_id}",
                    capability=request.capability,
                    scopes=request.scopes,
                    pathPolicies=request.pathPolicies,
                    budget=request.budget,
                ),
                approval_id,
            )
            print(json.dumps(grant.model_dump(mode="json", by_alias=True), indent=2))
        elif args.plugin_command == "run":
            approval_ids: list[str] = []
            record = store.load_plugin_record(args.plugin_id)
            manifest = record[0] if record else None
            if args.confirm and manifest is not None and manifest.protocol in {"native-json", "mcp-stdio"}:
                approval_ids.append(
                    approve_immediately(
                        store,
                        f"plugin:{manifest.id}",
                        "plugin.compatibility.run",
                        f"Run compatibility plugin {manifest.name}; Python and MCP plugin adapters are not strict read containment",
                        ["plugin", "compatibility", manifest.protocol],
                    ).approvalId
                )
            if args.persist_memory and args.confirm:
                approval_ids.append(
                    approve_immediately(
                        store,
                        f"plugin:{args.plugin_id}",
                        "memory.write",
                        f"Persist clean facts from plugin {args.plugin_id} into audited memory",
                        ["memory", "plugin"],
                    ).approvalId
                )
            result = manager.call_tool(
                args.plugin_id,
                args.tool_name,
                PluginToolCallRequest(
                    cwd=args.cwd,
                    arguments=_parse_args(args.arg),
                    capabilityId=args.grant_id,
                    persistMemory=args.persist_memory,
                    approvalId=approval_ids[0] if approval_ids else None,
                    approvalIds=approval_ids,
                ),
            )
            print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
    except ApprovalRequired as exc:
        print(json.dumps(approval_required_response(exc.approval).model_dump(mode="json", by_alias=True), indent=2))
        raise SystemExit(2) from exc
    except PluginError as exc:
        print(json.dumps({"ok": False, "errorCode": "plugin_error", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc

