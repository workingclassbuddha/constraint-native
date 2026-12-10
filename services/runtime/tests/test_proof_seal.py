"""An exported proof must show it is complete, not only that the events it shows are genuine.

Reported against 0.1.0-alpha: dropping the last events of a proof and recomputing the unsigned root hashes (in
path.json and manifest.json) left a valid, key-pinned signature chain, so a proof could hide what an agent did at
the end of a session. Exported proofs now carry a seal signed over the event count, root hash, last signature,
run status and timestamps, and a proof file without one is rejected.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime.proof import seal_execution_path, verify_execution_path, verify_proof_file
from runtime.reports import export_proof_report
from runtime.schemas import PathEvent, ProofReportRequest
from runtime.signing import b64url_encode, sha256_json, stable_json, verification_key_fingerprint
from runtime.storage import RunStore

RUN = "seal_run"


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    for action in ("launch", "tool:workspace/read", "tool:workspace/write ../../.ssh/config"):
        store.append_path_event(
            PathEvent(runId=RUN, sequence=store.next_path_sequence(RUN), type="policy_decision", subject="test", action=action, data={"status": "executed"})
        )
    return store


@pytest.fixture()
def bundle(store: RunStore, tmp_path: Path) -> Path:
    report = export_proof_report(store, ProofReportRequest(pathKey=RUN, outDir=str(tmp_path / "reports"), includeRawJson=True), tmp_path)
    return Path(report.reportPath).parent


def _copy(bundle: Path, tmp_path: Path) -> tuple[Path, dict, dict]:
    copy = tmp_path / "edited"
    shutil.copytree(bundle, copy)
    return copy, json.loads((copy / "path.json").read_text(encoding="utf-8")), json.loads((copy / "manifest.json").read_text(encoding="utf-8"))


def _write(copy: Path, path: dict, manifest: dict) -> Path:
    (copy / "path.json").write_text(json.dumps(path), encoding="utf-8")
    (copy / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return copy


def _drop_last_event_and_recompute_roots(path: dict, manifest: dict) -> None:
    path["events"] = path["events"][:-1]
    root = sha256_json([event["signature"] for event in path["events"]])
    path["rootHash"] = root
    manifest["rootHash"] = root


def test_an_untouched_proof_is_valid_and_complete(bundle: Path):
    result = verify_proof_file(bundle)

    assert result.valid
    assert result.complete
    assert result.keyPinned
    assert result.checkedEvents == 3
    assert result.sealedAt is not None


def test_dropping_the_last_event_and_recomputing_the_roots_is_rejected(bundle: Path, tmp_path: Path):
    copy, path, manifest = _copy(bundle, tmp_path)
    _drop_last_event_and_recompute_roots(path, manifest)

    result = verify_proof_file(_write(copy, path, manifest))

    assert not result.valid
    assert result.tampered
    assert "seal covers 3 events but the path has 2" in result.reason


def test_dropping_the_seal_as_well_is_rejected(bundle: Path, tmp_path: Path):
    copy, path, manifest = _copy(bundle, tmp_path)
    _drop_last_event_and_recompute_roots(path, manifest)
    path.pop("seal")

    result = verify_proof_file(_write(copy, path, manifest))

    assert not result.valid
    assert not result.complete
    assert "no signed seal" in result.reason


def test_editing_the_seal_to_match_the_shorter_path_is_rejected(bundle: Path, tmp_path: Path):
    copy, path, manifest = _copy(bundle, tmp_path)
    _drop_last_event_and_recompute_roots(path, manifest)
    path["seal"].update(eventCount=2, rootHash=path["rootHash"], lastSignature=path["events"][-1]["signature"])

    result = verify_proof_file(_write(copy, path, manifest))

    assert not result.valid
    assert "seal signature invalid" in result.reason


def test_a_seal_re_signed_with_another_key_is_rejected(bundle: Path, tmp_path: Path):
    copy, path, manifest = _copy(bundle, tmp_path)
    _drop_last_event_and_recompute_roots(path, manifest)
    private = Ed25519PrivateKey.generate()
    public = b64url_encode(private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    seal = path["seal"]
    seal.update(
        eventCount=2,
        rootHash=path["rootHash"],
        lastSignature=path["events"][-1]["signature"],
        verificationPublicKey=public,
        keyFingerprint=verification_key_fingerprint(public),
    )
    body = {key: value for key, value in seal.items() if key != "signature"}
    seal["signature"] = "ed25519:" + b64url_encode(private.sign(stable_json(body).encode("utf-8")))

    result = verify_proof_file(_write(copy, path, manifest))

    assert not result.valid
    assert "untrusted key" in result.reason


def test_a_standalone_path_json_without_a_seal_is_rejected(store: RunStore, tmp_path: Path):
    path = store.load_path(RUN)
    assert path is not None
    loose = tmp_path / "loose.json"
    loose.write_text(path.model_dump_json(by_alias=True), encoding="utf-8")

    result = verify_proof_file(loose)

    assert not result.valid
    assert "no signed seal" in result.reason


def test_a_standalone_sealed_path_json_is_valid_and_complete(store: RunStore, tmp_path: Path):
    path = store.load_path(RUN)
    assert path is not None
    loose = tmp_path / "sealed.json"
    loose.write_text(seal_execution_path(path).model_dump_json(by_alias=True), encoding="utf-8")

    result = verify_proof_file(loose)

    assert result.valid
    assert result.complete


def test_an_unsealed_path_in_memory_is_valid_but_not_complete(store: RunStore):
    path = store.load_path(RUN)
    assert path is not None

    result = verify_execution_path(path)

    assert result.valid
    assert not result.complete
    assert "no seal" in result.reason


def test_a_proof_exported_mid_session_is_sealed_as_running(store: RunStore, tmp_path: Path):
    from runtime.schemas import AgentContainmentPolicy, AgentSession, AgentStatus

    store.save_agent_session(
        AgentSession(agentId="codex", task="t", workspace=str(tmp_path), capsulePath=str(tmp_path), pathKey=RUN, containmentPolicy=AgentContainmentPolicy())
    )
    report = export_proof_report(store, ProofReportRequest(pathKey=RUN, outDir=str(tmp_path / "live"), includeRawJson=True), tmp_path)
    bundle = Path(report.reportPath).parent
    sealed = json.loads((bundle / "path.json").read_text(encoding="utf-8"))

    assert sealed["status"] == sealed["seal"]["status"] == AgentStatus.RUNNING.value
    assert sealed["seal"]["completedAt"] is None
    assert verify_proof_file(bundle).complete
