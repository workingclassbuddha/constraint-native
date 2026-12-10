"""Policy, approvals and the gauntlet (including --redteam)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..approvals import ApprovalRequired, approval_required_response
from ..governance import deterministic_gauntlet
from ..schemas import (
    PolicyBundle,
    PolicyEvaluationRequest,
    PolicyPresetInstallRequest,
)
from ..storage import RunStore
from ..policy import active_policy_bundle, evaluate_policy_request, install_policy_bundle
from ..policy_presets import install_policy_preset, list_policy_presets




def _policy(args: argparse.Namespace) -> None:
    store = RunStore()
    if args.policy_command == "list":
        active_policy_bundle(store)
        print(json.dumps([bundle.model_dump(mode="json", by_alias=True) for bundle in store.list_policy_bundles()], indent=2))
    elif args.policy_command == "install":
        bundle = PolicyBundle.model_validate_json(Path(args.path).read_text(encoding="utf-8"))
        installed = install_policy_bundle(store, bundle)
        print(json.dumps(installed.model_dump(mode="json", by_alias=True), indent=2))
    elif args.policy_command == "explain":
        payload = {"decisionId": args.decision_id, "note": "policy decisions are embedded in signed path events; open the proof path to inspect rule and bundle ids"}
        print(json.dumps(payload, indent=2))
    elif args.policy_command == "evaluate":
        decision = evaluate_policy_request(
            store,
            PolicyEvaluationRequest(subject=args.subject, action=args.action, targetPath=args.path, riskTags=args.risk_tag),
        )
        print(json.dumps(decision.model_dump(mode="json", by_alias=True), indent=2))
    elif args.policy_command == "presets":
        if args.policy_presets_command == "list":
            print(json.dumps([preset.model_dump(mode="json", by_alias=True) for preset in list_policy_presets()], indent=2))
        elif args.policy_presets_command == "install":
            try:
                result = install_policy_preset(
                    store,
                    args.preset_id,
                    PolicyPresetInstallRequest(agentId=args.agent, workspace=args.workspace, confirm=args.confirm),
                )
                print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
            except ApprovalRequired as exc:
                print(json.dumps(approval_required_response(exc.approval).model_dump(mode="json", by_alias=True), indent=2))
                raise SystemExit(2) from exc



def _approvals(args: argparse.Namespace) -> None:
    store = RunStore()
    if args.approvals_command == "list":
        print(json.dumps([item.model_dump(mode="json", by_alias=True) for item in store.list_approvals()], indent=2))
    elif args.approvals_command == "resolve":
        approval = store.resolve_approval(args.approval_id, not args.deny)
        if approval is None:
            print(json.dumps({"ok": False, "errorCode": "approval_not_found", "typedError": "approval not found"}, indent=2))
            raise SystemExit(1)
        print(json.dumps(approval.model_dump(mode="json", by_alias=True), indent=2))



def _gauntlet(args: argparse.Namespace) -> None:
    if args.redteam:
        from .. import redteam

        card = redteam.run_redteam(args.scenario or None)
        print(json.dumps(card.as_dict(), indent=2) if args.json else card.render())
        raise SystemExit(0 if card.passed else 1)
    run = deterministic_gauntlet(selected_cases=args.case)
    RunStore().save_gauntlet_run(run)
    print(json.dumps(run.model_dump(mode="json", by_alias=True), indent=2))

