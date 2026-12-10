"""A proof's top-level metadata either matches its signed events or is covered by its seal.

Found by the property test for single-byte tampering: path.json's pathId, runId, status,
startedAt and completedAt were covered by no signature, so editing them left the proof "valid". runId and
pathId can be derived from the signed events and are checked against them. Status and the timestamps come from
the run record: an exported proof's signed seal covers them, and an unsealed path names them as unsigned.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from runtime.proof import verify_execution_path, verify_proof_file
from runtime.reports import export_proof_report
from runtime.schemas import ExecutionPath, PathEvent, ProofReportRequest
from runtime.storage import RunStore

UNSIGNED = ["status", "startedAt", "completedAt"]


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    store = RunStore(tmp_path / "runtime.sqlite3")
    for action in ("launch", "tool:workspace/read", "shutdown"):
        store.append_path_event(PathEvent(runId="meta_run", sequence=store.next_path_sequence("meta_run"), type="policy_decision", subject="test", action=action, data={"status": "executed"}))
    return store


def _bundle(store: RunStore, tmp_path: Path) -> Path:
    report = export_proof_report(store, ProofReportRequest(pathKey="meta_run", outDir=str(tmp_path / "reports"), includeRawJson=True), tmp_path)
    return Path(report.reportPath).parent


def _edit(bundle: Path, tmp_path: Path, **changes) -> Path:
    copy = tmp_path / "edited"
    shutil.copytree(bundle, copy)
    payload = json.loads((copy / "path.json").read_text(encoding="utf-8"))
    payload.update(changes)
    (copy / "path.json").write_text(json.dumps(payload), encoding="utf-8")
    return copy


def test_an_untouched_exported_proof_is_complete_with_nothing_unsigned(store: RunStore, tmp_path: Path):
    result = verify_proof_file(_bundle(store, tmp_path))

    assert result.valid
    assert result.complete
    assert result.unsignedFields == []


def test_an_unsealed_path_names_its_unsigned_fields(store: RunStore):
    path = store.load_path("meta_run")
    assert path is not None and path.seal is None

    result = verify_execution_path(path)

    assert result.valid
    assert not result.complete
    assert result.unsignedFields == UNSIGNED
    assert "not signed" in result.reason


@pytest.mark.parametrize("field, value", [("runId", "someone_else"), ("pathId", "path_someone_else")])
def test_editing_a_field_derived_from_the_signed_events_is_rejected(store: RunStore, tmp_path: Path, field: str, value: str):
    result = verify_proof_file(_edit(_bundle(store, tmp_path), tmp_path, **{field: value}))

    assert not result.valid
    assert result.tampered


def test_events_from_another_run_cannot_be_presented_as_this_one(store: RunStore):
    events = store.list_path_events("meta_run")
    borrowed = ExecutionPath(pathId="path_other_run", runId="other_run", status="COMPLETED", events=events, startedAt=events[0].timestamp)

    result = verify_execution_path(borrowed)

    assert not result.valid
    assert "meta_run" in result.reason


@pytest.mark.parametrize("field, value", [("status", "FAILED"), ("completedAt", "2030-01-01T00:00:00Z")])
def test_editing_run_status_or_timestamps_of_a_sealed_proof_is_rejected(store: RunStore, tmp_path: Path, field: str, value: str):
    result = verify_proof_file(_edit(_bundle(store, tmp_path), tmp_path, **{field: value}))

    assert not result.valid
    assert result.tampered
    assert "seal" in result.reason
