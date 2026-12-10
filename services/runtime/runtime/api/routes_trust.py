"""Tool broker and the trust root (status, rotate, verify)."""

from __future__ import annotations


from fastapi import HTTPException

from ..approvals import ApprovalRequired, approve_immediately, require_approved
from ..governance import (
    broker_tool_call,
    verify_capability_signature,
    verify_path_event_signature,
    verify_policy_signature,
)
from ..schemas import (
    BrokerToolRequest,
    BrokerToolResult,
    ProofVerificationRequest,
    ProofVerificationResult,
    VerificationKey,
    TrustRotateRequest,
    TrustStatus,
    TrustVerifyRequest,
    TrustVerifyResult,
)
from ..proof import verify_execution_path, verify_proof_file
from ..trust import TrustStore
from ..signing import ed25519_public_key, verification_key_fingerprint


from fastapi import APIRouter

import runtime.api as api
from . import _approval_response

router = APIRouter()


@router.post("/broker/tools/call", response_model=BrokerToolResult, response_model_by_alias=True)
def broker_call(request: BrokerToolRequest) -> BrokerToolResult:
    return broker_tool_call(request)


@router.get("/trust/status", response_model=TrustStatus, response_model_by_alias=True)
def trust_status() -> TrustStatus:
    material = TrustStore().load_or_create()
    return TrustStatus(
        backend=material.backend,
        service=material.service,
        account=material.account,
        initialized=material.initialized,
        fingerprint=material.fingerprint,
        signingAlgorithm="ed25519" if material.public_key else "legacy_hmac",
        publicKey=material.public_key,
        legacyKeyPresent=material.key is not None,
    )


@router.get("/trust/public-key", response_model=VerificationKey, response_model_by_alias=True)
def trust_public_key() -> VerificationKey:
    public_key = ed25519_public_key()
    return VerificationKey(keyId=verification_key_fingerprint(public_key), publicKey=public_key, fingerprint=verification_key_fingerprint(public_key))


@router.post("/trust/rotate", response_model_by_alias=True)
def trust_rotate(request: TrustRotateRequest):
    approval_id = request.approvalId
    if request.confirm:
        approval_id = approve_immediately(api.STORE, "trust", "trust.rotate", "Rotate the local governance signing key", ["trust", "root"]).approvalId
    try:
        require_approved(api.STORE, "trust", "trust.rotate", approval_id, "Rotate the local governance signing key", ["trust", "root"])
    except ApprovalRequired as exc:
        return _approval_response(exc)
    store = TrustStore()
    store.rotate_key()
    store.rotate_ed25519_private_key()
    material = store.status()
    return TrustStatus(
        backend=material.backend,
        service=material.service,
        account=material.account,
        initialized=material.initialized,
        fingerprint=material.fingerprint,
        signingAlgorithm="ed25519" if material.public_key else "legacy_hmac",
        publicKey=material.public_key,
        legacyKeyPresent=material.key is not None,
    )


@router.post("/trust/verify-proof", response_model=ProofVerificationResult, response_model_by_alias=True)
def trust_verify_proof(request: ProofVerificationRequest) -> ProofVerificationResult:
    try:
        return verify_proof_file(request.path, trusted_keys=request.trustedKeys or None, trusted_fingerprints=request.trustedFingerprints or None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/trust/verify-path", response_model=TrustVerifyResult, response_model_by_alias=True)
def trust_verify_path(request: TrustVerifyRequest) -> TrustVerifyResult:
    path = api.STORE.load_path(request.runId)
    if path is None:
        raise HTTPException(status_code=404, detail="run not found")
    pinned = verify_execution_path(path)
    if not pinned.valid:
        return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=pinned.checkedEvents, reason=pinned.reason)
    previous = None
    for event in path.events:
        if event.previousSignature != previous:
            return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=event.sequence, reason="signature chain link mismatch")
        if not event.keyFingerprint:
            return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=event.sequence, reason="path event is missing key fingerprint; legacy revalidation required")
        if not verify_path_event_signature(event):
            return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=event.sequence, reason="path event signature is invalid")
        if event.policyDecision and not verify_policy_signature(event.policyDecision):
            return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=event.sequence, reason="embedded policy decision signature is invalid")
        if event.capabilityGrant and not verify_capability_signature(event.capabilityGrant):
            return TrustVerifyResult(runId=request.runId, valid=False, checkedEvents=event.sequence, reason="embedded capability grant signature is invalid")
        previous = event.signature
    return TrustVerifyResult(runId=request.runId, valid=True, checkedEvents=len(path.events), reason="path signature chain is linked")


