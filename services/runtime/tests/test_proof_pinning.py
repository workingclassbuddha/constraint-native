"""Phase 1 Task 1: proof bundles verify only against pinned keys.

Threats: T-K3 (forged bundle accepted), T-K5 (key swap mid-chain), T-K2 (truncation).
Claims: C-P1, C-P3.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime.proof import verify_execution_path, verify_proof_file
from runtime.reports import export_proof_report
from runtime.schemas import ExecutionPath, PathEvent, ProofReportRequest
from runtime.signing import b64url_encode, sha256_json, stable_json, verification_key_fingerprint
from runtime.storage import RunStore
from runtime.trust import TrustStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust" / "trust.key"))
    monkeypatch.delenv("CNA_GOVERNANCE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("CNA_ED25519_SIGNING_KEY", raising=False)
    return RunStore(tmp_path / "runtime.sqlite3")


def _append(store: RunStore, run_id: str, action: str, data: dict | None = None) -> None:
    store.append_path_event(
        PathEvent(
            runId=run_id,
            sequence=store.next_path_sequence(run_id),
            type="policy_decision",
            subject="test",
            action=action,
            data=data or {"status": "executed"},
        )
    )


def _bundle(store: RunStore, tmp_path: Path, run_id: str = "pinned_path") -> Path:
    _append(store, run_id, "launch")
    _append(store, run_id, "tool:network/request", {"status": "blocked", "url": "https://example.com"})
    _append(store, run_id, "shutdown")
    report = export_proof_report(store, ProofReportRequest(pathKey=run_id, outDir=str(tmp_path / "reports"), includeRawJson=True), tmp_path)
    return Path(report.reportPath).parent


def _attacker_key() -> tuple[Ed25519PrivateKey, str]:
    private = Ed25519PrivateKey.generate()
    public = b64url_encode(private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    return private, public


def _resign(events: list[dict], private: Ed25519PrivateKey, public: str) -> None:
    previous = None
    for event in events:
        event["previousSignature"] = previous
        event["verificationPublicKey"] = public
        event["keyFingerprint"] = verification_key_fingerprint(public)
        body = {key: value for key, value in event.items() if key != "signature"}
        event["signature"] = "ed25519:" + b64url_encode(private.sign(stable_json(body).encode("utf-8")))
        previous = event["signature"]


def _forge(bundle: Path, out: Path) -> Path:
    """Reproduces audit experiment E1: flip a blocked event to allowed and re-sign with a fresh key."""
    shutil.copytree(bundle, out)
    payload = json.loads((out / "path.json").read_text(encoding="utf-8"))
    for event in payload["events"]:
        if event["action"] == "tool:network/request":
            event["data"]["status"] = "allowed"
            event["data"]["url"] = "https://attacker.example/exfil"
    private, public = _attacker_key()
    _resign(payload["events"], private, public)
    (out / "path.json").write_text(json.dumps(payload), encoding="utf-8")
    key_file = out / "verification-key.json"
    key_file.write_text(json.dumps({"algorithm": "ed25519", "publicKey": public, "fingerprint": verification_key_fingerprint(public)}), encoding="utf-8")
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    manifest["rootHash"] = sha256_json([event["signature"] for event in payload["events"]])
    (out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return out


def test_forged_bundle_resigned_with_attacker_key_is_rejected(store: RunStore, tmp_path: Path):
    forged = _forge(_bundle(store, tmp_path), tmp_path / "forged")

    result = verify_proof_file(forged)

    assert result.valid is False
    assert result.keyPinned is False
    assert result.publicVerifiable is False
    assert "untrusted key" in result.reason


def test_forged_bundle_is_rejected_even_if_reader_pins_the_bundles_own_key_file(store: RunStore, tmp_path: Path):
    """The bundle's verification-key.json is never a trust anchor on its own."""
    forged = _forge(_bundle(store, tmp_path), tmp_path / "forged")
    real_key = TrustStore().status().public_key

    result = verify_proof_file(forged, trusted_keys=[real_key])

    assert result.valid is False
    assert result.keyPinned is False


def test_genuine_bundle_verifies_against_local_trust_and_reports_pinned_key(store: RunStore, tmp_path: Path):
    bundle = _bundle(store, tmp_path)

    result = verify_proof_file(bundle)

    assert result.valid is True
    assert result.keyPinned is True
    assert result.publicVerifiable is True
    assert result.trustedKeyFingerprints == [TrustStore().status().public_key_fingerprint]


def test_third_party_verifies_with_explicit_key_and_no_local_trust(store: RunStore, tmp_path: Path, monkeypatch):
    bundle = _bundle(store, tmp_path)
    public_key = TrustStore().status().public_key
    # A third party has no access to the producer's trust store.
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "elsewhere" / "trust.key"))

    assert verify_proof_file(bundle, trusted_keys=[public_key]).valid is True
    assert verify_proof_file(bundle).valid is False


def test_third_party_can_pin_by_fingerprint(store: RunStore, tmp_path: Path, monkeypatch):
    bundle = _bundle(store, tmp_path)
    fingerprint = TrustStore().status().public_key_fingerprint
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "elsewhere" / "trust.key"))

    assert verify_proof_file(bundle, trusted_fingerprints=[fingerprint]).valid is True
    assert verify_proof_file(bundle, trusted_fingerprints=["0" * 16]).valid is False


def test_fingerprint_pins_reject_short_prefixes(store: RunStore, tmp_path: Path):
    bundle = _bundle(store, tmp_path)
    fingerprint = TrustStore().status().public_key_fingerprint

    with pytest.raises(ValueError, match="at least 16"):
        verify_proof_file(bundle, trusted_fingerprints=[fingerprint[:8]])


def test_bundle_without_root_hash_is_rejected(store: RunStore, tmp_path: Path):
    bundle = _bundle(store, tmp_path)
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    manifest.pop("rootHash", None)
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    result = verify_proof_file(bundle)

    assert result.valid is False
    assert "rootHash" in result.reason


def test_truncated_bundle_is_rejected(store: RunStore, tmp_path: Path):
    bundle = _bundle(store, tmp_path)
    payload = json.loads((bundle / "path.json").read_text(encoding="utf-8"))
    payload["events"] = payload["events"][:-1]
    (bundle / "path.json").write_text(json.dumps(payload), encoding="utf-8")

    result = verify_proof_file(bundle)

    assert result.valid is False
    assert result.tampered is True


def test_mid_chain_switch_to_untrusted_key_is_rejected(store: RunStore, tmp_path: Path):
    _append(store, "swap", "one")
    _append(store, "swap", "two")
    path = store.load_path("swap")
    assert path is not None
    events = [event.model_dump(mode="json", by_alias=True) for event in path.events]
    private, public = _attacker_key()
    # Keep event 1 genuine; re-sign event 2 with an unannounced key, chained to event 1.
    tail = events[1:]
    body_prev = events[0]["signature"]
    tail[0]["previousSignature"] = body_prev
    tail[0]["verificationPublicKey"] = public
    tail[0]["keyFingerprint"] = verification_key_fingerprint(public)
    body = {key: value for key, value in tail[0].items() if key != "signature"}
    tail[0]["signature"] = "ed25519:" + b64url_encode(private.sign(stable_json(body).encode("utf-8")))
    swapped = ExecutionPath.model_validate({**path.model_dump(mode="json", by_alias=True), "events": events[:1] + tail})

    result = verify_execution_path(swapped)

    assert result.valid is False
    assert result.checkedEvents == 2
    assert "untrusted key" in result.reason


def test_announced_rotation_stays_valid_locally_but_needs_both_keys_for_third_parties(store: RunStore, tmp_path: Path):
    _append(store, "rotating", "before")
    old_key = TrustStore().status().public_key
    TrustStore().rotate_ed25519_private_key()
    new_key = TrustStore().status().public_key
    _append(store, "rotating", "after")
    path = store.load_path("rotating")
    assert path is not None

    assert verify_execution_path(path).valid is True
    assert set(TrustStore().trusted_public_keys()) == {old_key, new_key}
    assert verify_execution_path(path, trusted_keys=[new_key]).valid is False
    assert verify_execution_path(path, trusted_keys=[old_key, new_key]).valid is True


def test_cli_verify_proof_accepts_key_and_fingerprint_flags(store: RunStore, tmp_path: Path, monkeypatch, capsys):
    from runtime.cli import main

    bundle = _bundle(store, tmp_path)
    material = TrustStore().status()
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "elsewhere" / "trust.key"))

    main(["verify", "proof", str(bundle), "--fingerprint", material.public_key_fingerprint])
    assert json.loads(capsys.readouterr().out)["keyPinned"] is True

    main(["verify", "proof", str(bundle), "--key", material.public_key])
    assert json.loads(capsys.readouterr().out)["valid"] is True

    with pytest.raises(SystemExit):
        main(["verify", "proof", str(bundle)])


def test_cli_verify_proof_accepts_key_starting_with_dash(store: RunStore, tmp_path: Path, capsys):
    # base64url keys start with "-" about one time in 64; `--key <publicKey>` must still treat it as the value.
    from runtime.cli import main

    bundle = _bundle(store, tmp_path)
    other_key = "-" + TrustStore().status().public_key[1:]

    with pytest.raises(SystemExit) as exit_info:
        main(["verify", "proof", str(bundle), "--key", other_key])
    assert exit_info.value.code == 1  # verified and rejected, not argparse's usage error (2)
    assert json.loads(capsys.readouterr().out)["valid"] is False
