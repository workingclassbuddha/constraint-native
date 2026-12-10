"""Proof verification.

Trust model:

* A path is valid only if every Ed25519 event verifies against a **trusted** public key.
* Trusted keys come from the verifier, never from the bundle: explicit ``trusted_keys``, keys whose
  fingerprint the verifier pinned with ``trusted_fingerprints``, or — when neither is given — the local
  trust store's keyring (current key plus keys retired by rotation).
* A key change mid-chain is accepted only when the new key is trusted too (an announced rotation).
* The chain alone can't show completeness: dropping the last events and recomputing the unsigned ``rootHash``
  leaves a valid chain. Exported proofs therefore carry a signed seal (``PathSeal``) over the event count, root
  hash, last signature, run status and timestamps. A proof file without a seal is rejected; a sealed one reports
  ``complete=True``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .schemas import ExecutionPath, PathSeal, ProofVerificationResult
from .signing import (
    ed25519_public_key,
    sha256_json,
    sha256_text,
    sign_json,
    signature_algorithm,
    verification_key_fingerprint,
    verify_json_signature,
)

MIN_FINGERPRINT_HEX = 16


# path.json fields no signature covers: they come from the run record, not the signed event chain. A "valid"
# result vouches for the events (and runId/pathId, which are checked against them), not for these.
UNSIGNED_PATH_FIELDS = ("status", "startedAt", "completedAt")


def _root_hash(path: ExecutionPath) -> str | None:
    return sha256_json([event.signature for event in path.events]) if path.events else None


def seal_execution_path(path: ExecutionPath) -> ExecutionPath:
    """Return ``path`` with a seal signed by the local trust key over what it holds right now."""
    public_key = ed25519_public_key()
    seal = PathSeal(
        runId=path.runId,
        pathId=path.pathId,
        eventCount=len(path.events),
        rootHash=_root_hash(path),
        lastSignature=path.events[-1].signature if path.events else None,
        status=path.status,
        startedAt=path.startedAt,
        completedAt=path.completedAt,
        keyFingerprint=verification_key_fingerprint(public_key),
        verificationPublicKey=public_key,
    )
    signature = sign_json(seal.model_dump(mode="json", by_alias=True, exclude={"signature"}))
    return path.model_copy(update={"rootHash": seal.rootHash, "seal": seal.model_copy(update={"signature": signature})})


def _seal_problem(path: ExecutionPath, trusted_by_fingerprint: dict[str, str]) -> str | None:
    """Why the seal doesn't vouch for this path, or None when it does."""
    seal = path.seal
    assert seal is not None
    if signature_algorithm(seal.signature) != "ed25519":
        return "seal is not Ed25519-signed"
    signer_fp = verification_key_fingerprint(seal.verificationPublicKey)
    if signer_fp != seal.keyFingerprint:
        return "seal key fingerprint mismatch"
    if trusted_by_fingerprint.get(signer_fp) != seal.verificationPublicKey:
        return f"seal is signed by an untrusted key ({signer_fp})"
    payload = seal.model_dump(mode="json", by_alias=True, exclude={"signature"})
    if not verify_json_signature(payload, seal.signature, public_key=seal.verificationPublicKey):
        return "seal signature invalid"
    if seal.runId != path.runId or seal.pathId != path.pathId:
        return "seal belongs to a different path"
    if seal.eventCount != len(path.events):
        return f"seal covers {seal.eventCount} events but the path has {len(path.events)}: events were removed or added"
    if seal.rootHash != _root_hash(path) or seal.lastSignature != (path.events[-1].signature if path.events else None):
        return "path events do not match the signed seal"
    if seal.status != path.status or seal.startedAt != path.startedAt or seal.completedAt != path.completedAt:
        return "run status or timestamps do not match the signed seal"
    return None


def local_trusted_keys() -> list[str]:
    from .trust import TrustStore

    try:
        return TrustStore().trusted_public_keys()
    except Exception:
        return []


def keys_matching_fingerprints(candidates: list[str], fingerprints: list[str]) -> list[str]:
    """Return candidate keys whose SHA-256 fingerprint starts with one of the pinned fingerprints.

    Fingerprints are hex prefixes of SHA-256(publicKey) and must be at least 16 hex characters (64 bits).
    The default 16-character display fingerprint is the minimum; the full 64-character value is stronger.
    """
    normalized: list[str] = []
    for fingerprint in fingerprints:
        value = fingerprint.strip().lower()
        if len(value) < MIN_FINGERPRINT_HEX or any(char not in "0123456789abcdef" for char in value):
            raise ValueError(f"fingerprint pins must be at least {MIN_FINGERPRINT_HEX} hex characters")
        normalized.append(value)
    matched: list[str] = []
    for key in candidates:
        digest = sha256_text(key)
        if any(digest.startswith(value) for value in normalized) and key not in matched:
            matched.append(key)
    return matched


def verify_execution_path(
    path: ExecutionPath,
    public_key: str | None = None,
    trusted_keys: list[str] | None = None,
) -> ProofVerificationResult:
    """Verify a path's signature chain against trusted keys.

    ``public_key`` is kept for backwards compatibility and is treated as a single trusted key.
    With no keys supplied, the local trust store's keyring is used.
    """
    explicit = [key for key in [*(trusted_keys or []), *([public_key] if public_key else [])] if key]
    local_mode = not explicit
    trusted = explicit or local_trusted_keys()
    trusted_by_fingerprint = {verification_key_fingerprint(key): key for key in trusted}
    trusted_fingerprints = sorted(trusted_by_fingerprint)
    signer_fingerprints: list[str] = []
    previous: str | None = None
    algorithms: set[str] = set()

    def fail(index: int, reason: str) -> ProofVerificationResult:
        return ProofVerificationResult(
            valid=False,
            checkedEvents=index,
            reason=reason,
            pathKey=path.runId,
            signatureAlgorithm=_algorithm_label(algorithms),
            publicVerifiable=False,
            tampered=True,
            keyPinned=False,
            trustedKeyFingerprints=trusted_fingerprints,
            signerKeyFingerprints=signer_fingerprints,
            unsignedFields=list(UNSIGNED_PATH_FIELDS),
        )

    # Top-level fields that can be derived from the signed events must match them: otherwise
    # a valid chain could be relabelled as a different run.
    if path.pathId != f"path_{path.runId}":
        return fail(0, f"pathId {path.pathId!r} does not match runId {path.runId!r}")
    for index, event in enumerate(path.events, start=1):
        if event.runId != path.runId:
            return fail(index - 1, f"event at sequence {event.sequence} belongs to run {event.runId!r}, not {path.runId!r}")

    for index, event in enumerate(path.events, start=1):
        algorithm = signature_algorithm(event.signature)
        algorithms.add("legacy_hmac" if algorithm == "hmac-sha256" else algorithm)
        if event.previousSignature != previous:
            return fail(index, f"previous signature link failed at sequence {event.sequence}")
        payload = event.model_dump(mode="json", by_alias=True, exclude={"signature"})
        if algorithm == "ed25519":
            embedded = event.verificationPublicKey
            if embedded:
                signer_fp = verification_key_fingerprint(embedded)
                if event.keyFingerprint and signer_fp != event.keyFingerprint:
                    return fail(index, f"verification key fingerprint mismatch at sequence {event.sequence}")
                key = trusted_by_fingerprint.get(signer_fp)
                if key != embedded:
                    key = None
            else:
                signer_fp = event.keyFingerprint or "unknown"
                key = trusted_by_fingerprint.get(signer_fp)
            if signer_fp not in signer_fingerprints:
                signer_fingerprints.append(signer_fp)
            if key is None:
                return fail(index, f"event at sequence {event.sequence} is signed by an untrusted key ({signer_fp})")
            ok = verify_json_signature(payload, event.signature, public_key=key)
        elif algorithm == "hmac-sha256":
            # Legacy HMAC can only be checked with the local secret; never publicly verifiable.
            ok = local_mode and verify_json_signature(payload, event.signature)
        else:
            ok = False
        if not ok:
            return fail(index, f"signature invalid at sequence {event.sequence}")
        previous = event.signature

    # Checked after the chain, so a forged or re-signed chain reports the more specific reason first.
    if path.rootHash is not None and path.events and path.rootHash != sha256_json([event.signature for event in path.events]):
        return fail(len(path.events), "path rootHash does not match its events")

    complete = False
    if path.seal is not None:
        problem = _seal_problem(path, trusted_by_fingerprint)
        if problem:
            return fail(len(path.events), problem)
        complete = bool(path.events)

    label = _algorithm_label(algorithms)
    pinned = bool(path.events) and label == "ed25519"
    if not path.events:
        reason = "path has no events"
    elif complete:
        reason = "signature chain and seal valid against pinned keys; the record is complete as of its seal"
    else:
        reason = (
            "signature chain valid against pinned keys; no seal, so this shows the events present, not that none "
            "were removed from the end; run status and timestamps are not signed"
        )
    return ProofVerificationResult(
        valid=bool(path.events),
        checkedEvents=len(path.events),
        reason=reason,
        pathKey=path.runId,
        signatureAlgorithm=label,
        publicVerifiable=pinned,
        tampered=False,
        keyPinned=pinned,
        trustedKeyFingerprints=trusted_fingerprints,
        signerKeyFingerprints=signer_fingerprints,
        unsignedFields=[] if complete else list(UNSIGNED_PATH_FIELDS),
        complete=complete,
        sealedAt=path.seal.sealedAt if complete and path.seal else None,
    )


def verify_proof_file(
    path: str | Path,
    trusted_keys: list[str] | None = None,
    trusted_fingerprints: list[str] | None = None,
) -> ProofVerificationResult:
    proof_path = Path(path).expanduser().resolve()
    if proof_path.is_dir():
        manifest_path = proof_path / "manifest.json"
        if not manifest_path.exists():
            return ProofVerificationResult(valid=False, reason="proof bundle manifest not found", tampered=True)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        exported_path = ExecutionPath.model_validate_json((proof_path / "path.json").read_text(encoding="utf-8"))
        keys = _resolve_trusted_keys(exported_path, proof_path, trusted_keys, trusted_fingerprints)
        if keys == [] and (trusted_keys or trusted_fingerprints):
            return _no_matching_pin(exported_path)
        result = verify_execution_path(exported_path, trusted_keys=keys)
        if not result.valid:
            return result
        root_hash = manifest.get("rootHash")
        if not root_hash:
            return result.model_copy(update={"valid": False, "reason": "proof bundle manifest has no rootHash", "tampered": True, "keyPinned": False, "publicVerifiable": False})
        if sha256_json([event.signature for event in exported_path.events]) != root_hash:
            return result.model_copy(update={"valid": False, "reason": "proof bundle root hash does not match manifest", "tampered": True, "keyPinned": False, "publicVerifiable": False})
        return _require_seal(result)
    if proof_path.name == "report.md":
        return verify_proof_file(proof_path.parent, trusted_keys, trusted_fingerprints)
    payload = json.loads(proof_path.read_text(encoding="utf-8"))
    if "events" in payload:
        exported_path = ExecutionPath.model_validate(payload)
        keys = _resolve_trusted_keys(exported_path, None, trusted_keys, trusted_fingerprints)
        if keys == [] and (trusted_keys or trusted_fingerprints):
            return _no_matching_pin(exported_path)
        return _require_seal(verify_execution_path(exported_path, trusted_keys=keys))
    return ProofVerificationResult(valid=False, reason="unsupported proof file shape", tampered=True)


def _require_seal(result: ProofVerificationResult) -> ProofVerificationResult:
    """An exported proof must show it is complete; a chain without a seal could have lost its last events."""
    if not result.valid or result.complete:
        return result
    return result.model_copy(
        update={
            "valid": False,
            "publicVerifiable": False,
            "reason": "proof has no signed seal, so it can't show that no events were removed from the end; "
            "re-export it with this version",
        }
    )


def _resolve_trusted_keys(
    exported_path: ExecutionPath,
    bundle_dir: Path | None,
    trusted_keys: list[str] | None,
    trusted_fingerprints: list[str] | None,
) -> list[str] | None:
    """Explicit keys plus bundle-supplied keys that match a pinned fingerprint. ``None`` means local trust."""
    keys = [key for key in (trusted_keys or []) if key]
    if trusted_fingerprints:
        candidates = [event.verificationPublicKey for event in exported_path.events if event.verificationPublicKey]
        if bundle_dir is not None:
            candidates.extend(_bundle_key_candidates(bundle_dir))
        keys.extend(key for key in keys_matching_fingerprints(candidates, trusted_fingerprints) if key not in keys)
    if not trusted_keys and not trusted_fingerprints:
        return None
    return keys


def _bundle_key_candidates(bundle_dir: Path) -> list[str]:
    key_json = bundle_dir / "verification-key.json"
    if not key_json.exists():
        return []
    try:
        data: Any = json.loads(key_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    key = data.get("publicKey") if isinstance(data, dict) else None
    return [key] if isinstance(key, str) else []


def _no_matching_pin(exported_path: ExecutionPath) -> ProofVerificationResult:
    signers = sorted({event.keyFingerprint for event in exported_path.events if event.keyFingerprint})
    return ProofVerificationResult(
        valid=False,
        checkedEvents=0,
        reason="no pinned key matches this bundle's signers",
        pathKey=exported_path.runId,
        tampered=True,
        signerKeyFingerprints=signers,
    )


def _algorithm_label(algorithms: set[str]) -> str:
    algorithms.discard("unsigned")
    if not algorithms:
        return "unknown"
    if len(algorithms) == 1:
        return next(iter(algorithms))
    return "mixed"
