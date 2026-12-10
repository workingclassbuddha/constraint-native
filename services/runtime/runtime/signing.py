from __future__ import annotations

import hashlib
import hmac
import json
import os
import base64
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


DEFAULT_SIGNER = "local-governance-key"
LEGACY_HMAC_ALGORITHM = "hmac-sha256"
ED25519_ALGORITHM = "ed25519"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(payload: Any) -> str:
    return sha256_text(stable_json(payload))


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def signing_key() -> bytes:
    if os.getenv("CNA_GOVERNANCE_SIGNING_KEY"):
        return os.environ["CNA_GOVERNANCE_SIGNING_KEY"].encode("utf-8")
    try:
        from .trust import TrustStore

        material = TrustStore().load_or_create()
    except Exception as exc:
        # Fail closed: never sign with a well-known fallback key (that would make every signature forgeable).
        raise RuntimeError(f"trust store unavailable; refusing to sign: {exc}") from exc
    if not material.key:
        raise RuntimeError("trust store returned no signing key; refusing to sign")
    return material.key


def ed25519_private_key_bytes() -> bytes:
    if os.getenv("CNA_ED25519_SIGNING_KEY"):
        return b64url_decode(os.environ["CNA_ED25519_SIGNING_KEY"])
    try:
        from .trust import TrustStore

        return TrustStore().load_or_create_ed25519_private_key()
    except Exception as exc:
        raise RuntimeError(f"trust store unavailable; refusing to sign: {exc}") from exc


def ed25519_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(ed25519_private_key_bytes())


def ed25519_public_key_bytes() -> bytes:
    return ed25519_private_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def ed25519_public_key() -> str:
    return b64url_encode(ed25519_public_key_bytes())


def verification_key_fingerprint(public_key: str | None = None) -> str:
    key = public_key or ed25519_public_key()
    return sha256_text(key)[:16]


def key_fingerprint() -> str:
    try:
        from .trust import TrustStore

        material = TrustStore().load_or_create()
        if material.public_key_fingerprint:
            return material.public_key_fingerprint
    except Exception:
        pass
    return verification_key_fingerprint()


def sign_json_legacy(payload: Any) -> str:
    digest = hmac.new(signing_key(), stable_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def sign_json(payload: Any) -> str:
    signature = ed25519_private_key().sign(stable_json(payload).encode("utf-8"))
    return f"ed25519:{b64url_encode(signature)}"


def signature_algorithm(signature: str | None) -> str:
    if not signature:
        return "unsigned"
    if signature.startswith("ed25519:"):
        return ED25519_ALGORITHM
    if signature.startswith("hmac-sha256:"):
        return LEGACY_HMAC_ALGORITHM
    return "unknown"


def verify_json_signature(payload: Any, signature: str, public_key: str | None = None) -> bool:
    if signature.startswith("hmac-sha256:"):
        return hmac.compare_digest(sign_json_legacy(payload), signature) or hmac.compare_digest(sign_json_legacy(_legacy_payload(payload)), signature)
    if signature.startswith("ed25519:"):
        try:
            key_bytes = b64url_decode(public_key) if public_key else ed25519_public_key_bytes()
            verifier = Ed25519PublicKey.from_public_bytes(key_bytes)
            verifier.verify(b64url_decode(signature.split(":", 1)[1]), stable_json(payload).encode("utf-8"))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
    return False


def _legacy_payload(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {
            key: _legacy_payload(value)
            for key, value in payload.items()
            if key not in {"signatureAlgorithm", "signaturePayloadHash", "policyBundleId", "policyRuleId", "inputHash"}
        }
    if isinstance(payload, list):
        return [_legacy_payload(item) for item in payload]
    return payload
