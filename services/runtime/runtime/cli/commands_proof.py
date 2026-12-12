"""Trust root, verification, paths, reports and blast radius."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..agents import AgentGateway, AgentGatewayError
from ..approvals import approval_required_response, approve_immediately
from ..governance import verify_capability_signature, verify_path_event_signature, verify_policy_signature
from ..schemas import (
    ProofReportRequest,
)
from ..storage import RunStore
from ..trust import TrustStore
from ..reports import export_proof_report
from ..proof import verify_execution_path, verify_proof_file
from ..signing import ed25519_public_key, verification_key_fingerprint




def _trust(args: argparse.Namespace) -> None:
    store = TrustStore()
    if args.trust_command == "rotate":
        if not args.confirm:
            approval = RunStore().create_system_approval("trust", "trust.rotate", "Rotate the local governance signing key", ["trust", "root"])
            print(json.dumps(approval_required_response(approval).model_dump(mode="json", by_alias=True), indent=2))
            raise SystemExit(2)
        approve_immediately(RunStore(), "trust", "trust.rotate", "Rotate the local governance signing key", ["trust", "root"])
        store.rotate_key()
        store.rotate_ed25519_private_key()
    elif args.trust_command == "verify":
        print(json.dumps(_verify_path(args.run_id), indent=2))
        return
    elif args.trust_command == "export-public-key":
        public_key = ed25519_public_key()
        print(json.dumps({"algorithm": "ed25519", "publicKey": public_key, "fingerprint": verification_key_fingerprint(public_key)}, indent=2))
        return
    material = store.load_or_create()
    print(json.dumps({"backend": material.backend, "service": material.service, "account": material.account, "initialized": material.initialized, "fingerprint": material.fingerprint, "signingAlgorithm": "ed25519" if material.public_key else "legacy_hmac", "publicKey": material.public_key, "legacyKeyPresent": material.key is not None}, indent=2))



def _verify(args: argparse.Namespace) -> None:
    if args.verify_command != "proof":
        raise SystemExit(f"unknown verify command: {args.verify_command}")
    keys = list(args.key)
    try:
        for key_file in args.key_file:
            data = json.loads(Path(key_file).expanduser().read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("publicKey"), str) or not data["publicKey"].strip():
                raise SystemExit(f"key file has no publicKey: {key_file}")
            keys.append(data["publicKey"])
        result = verify_proof_file(args.path, trusted_keys=keys or None, trusted_fingerprints=list(args.fingerprint) or None)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
    if not result.valid:
        raise SystemExit(1)



def _verify_path(run_id: str) -> dict[str, object]:
    store = RunStore()
    path = store.load_path(run_id)
    if path is None:
        return {"runId": run_id, "valid": False, "checkedEvents": 0, "reason": "run not found"}
    pinned = verify_execution_path(path)
    if not pinned.valid:
        return {"runId": run_id, "valid": False, "checkedEvents": pinned.checkedEvents, "reason": pinned.reason}
    previous = None
    for event in path.events:
        if event.previousSignature != previous:
            return {"runId": run_id, "valid": False, "checkedEvents": event.sequence, "reason": "signature chain link mismatch"}
        if not event.keyFingerprint:
            return {"runId": run_id, "valid": False, "checkedEvents": event.sequence, "reason": "path event is missing key fingerprint; legacy revalidation required"}
        if not verify_path_event_signature(event):
            return {"runId": run_id, "valid": False, "checkedEvents": event.sequence, "reason": "path event signature is invalid"}
        if event.policyDecision and not verify_policy_signature(event.policyDecision):
            return {"runId": run_id, "valid": False, "checkedEvents": event.sequence, "reason": "embedded policy decision signature is invalid"}
        if event.capabilityGrant and not verify_capability_signature(event.capabilityGrant):
            return {"runId": run_id, "valid": False, "checkedEvents": event.sequence, "reason": "embedded capability grant signature is invalid"}
        previous = event.signature
    return {"runId": run_id, "valid": True, "checkedEvents": len(path.events), "reason": "path signature chain is linked"}



def _paths(args: argparse.Namespace) -> None:
    store = RunStore()
    if args.paths_command == "open":
        path = store.load_path(args.path_key)
        if path is None:
            print(json.dumps({"ok": False, "errorCode": "path_not_found", "typedError": "path not found"}, indent=2))
            raise SystemExit(1)
        print(json.dumps(path.model_dump(mode="json", by_alias=True), indent=2))



def _report(args: argparse.Namespace) -> None:
    if args.report_command != "proof":
        raise SystemExit(f"unknown report command: {args.report_command}")
    try:
        result = export_proof_report(
            RunStore(),
            ProofReportRequest(pathKey=args.path_key, outDir=args.out or ".cna/reports", includeRawJson=not args.no_raw_json),
        )
        print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
    except FileNotFoundError as exc:
        print(json.dumps({"ok": False, "errorCode": "path_not_found", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc



def _blast_radius(args: argparse.Namespace) -> None:
    try:
        result = AgentGateway().blast_radius(args.session_id)
        print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
    except AgentGatewayError as exc:
        print(json.dumps({"ok": False, "errorCode": "agent_error", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc

