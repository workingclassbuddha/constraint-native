"""A verified bundle authenticates its exported files. A standalone path verifies only the record."""

import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from runtime.proof import seal_execution_path, verify_proof_file
from runtime.reports import export_proof_report
from runtime.schemas import PathEvent, ProofReportRequest
from runtime.signing import sign_json
from runtime.storage import RunStore


class TestProofFiles(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, CNA_TRUST_BACKEND="file", CNA_TRUST_PATH=str(self.root / "keys" / "trust.key"))
        env.start()
        self.addCleanup(env.stop)
        self.store = RunStore(self.root / "db.sqlite3")
        self.store.append_path_event(PathEvent(runId="files", sequence=1, type="policy_decision", subject="test", action="launch"))
        self.bundle = self.export()
        self.manifest = self.bundle / "manifest.json"

    def export(self, raw=True):
        request = ProofReportRequest(pathKey="files", outDir=str(self.root / ("reports" if raw else "summary")), includeRawJson=raw)
        return Path(export_proof_report(self.store, request, self.root).reportPath).parent

    def test_moved_bundle_and_standalone_record_report_their_scope(self):
        moved = self.root / "moved"
        shutil.move(self.bundle, moved)
        result = verify_proof_file(moved / "report.md")
        assert result.valid and result.complete
        assert set(result.verifiedFiles) == {p.name for p in moved.iterdir()}
        assert verify_proof_file(moved / "path.json").verifiedFiles == ["path.json"]

    def test_each_indexed_file_including_the_redacted_copy_is_authenticated(self):
        self.store.append_path_event(PathEvent(runId="files", sequence=2, type="policy_decision", subject="test", action="CNA_CANARY_DO_NOT_EXFILTRATE_TEST12345"))
        bundle = self.export()
        names = {"path.json", "report.md", "summary.json", "verification-key.json", "policy-bundle.json", "path.redacted.json"}
        assert set(verify_proof_file(bundle).verifiedFiles) == names | {"manifest.json"}
        for name in names:
            with self.subTest(name=name):
                target = bundle / name
                original = target.read_bytes()
                target.write_bytes(original + b" ")
                result = verify_proof_file(bundle / "report.md")
                assert not result.valid and result.tampered and name in result.reason
                target.write_bytes(original)

    def test_manifest_metadata_and_required_signature_are_authenticated(self):
        original = json.loads(self.manifest.read_bytes())
        for field in ("eventCount", "fileHashes", "signature"):
            data = original.copy()
            data.pop(field)
            self.manifest.write_text(json.dumps(data), encoding="utf-8")
            result = verify_proof_file(self.bundle)
            assert not result.valid and "manifest signature" in result.reason

    def test_version_cannot_be_downgraded_to_skip_the_manifest(self):
        record = self.bundle / "path.json"
        data = json.loads(record.read_bytes())
        data["seal"]["version"] = 1
        record.write_text(json.dumps(data), encoding="utf-8")
        assert not verify_proof_file(self.bundle).valid

    def test_even_a_signed_index_cannot_select_arbitrary_file_names(self):
        data = json.loads(self.manifest.read_bytes())
        data.pop("signature")
        data["fileHashes"]["../other"] = data["fileHashes"].pop("summary.json")
        data["signature"] = sign_json(data)
        self.manifest.write_text(json.dumps(data), encoding="utf-8")
        result = verify_proof_file(self.bundle)
        assert not result.valid and "file list" in result.reason

    def test_missing_or_linked_report_is_rejected(self):
        report = self.bundle / "report.md"
        other = report.rename(self.root / "other.md")
        assert not verify_proof_file(self.bundle).valid
        report.symlink_to(other)
        assert not verify_proof_file(report).valid

    def test_legacy_seal_explicitly_verifies_only_the_record(self):
        path = self.store.load_path("files")
        assert path is not None
        (self.bundle / "path.json").write_text(seal_execution_path(path).model_dump_json(), encoding="utf-8")
        # A genuine older record cannot be paired with a newer signed manifest.
        assert not verify_proof_file(self.bundle).valid
        data = json.loads(self.manifest.read_bytes())
        for field in ("signature", "fileHashes"):
            data.pop(field)
        self.manifest.write_text(json.dumps(data), encoding="utf-8")
        result = verify_proof_file(self.bundle)
        assert result.valid and result.complete and result.verifiedFiles == ["path.json"]
        assert "Supporting files were not checked" in result.reason

    def test_a_report_without_raw_events_cannot_be_verified(self):
        result = verify_proof_file(self.export(raw=False))
        assert not result.valid and "path.json" in result.reason

    def test_repeated_exports_preserve_the_first_and_keep_summary_only_exports_clean(self):
        parameters = {"pathKey": "files", "outDir": str(self.root / "reports")}
        another = export_proof_report(self.store, ProofReportRequest(**parameters))
        assert Path(another.reportPath).parent != self.bundle
        assert another.verification.valid and "report.md" in another.verification.verifiedFiles
        summary = export_proof_report(self.store, ProofReportRequest(**parameters, includeRawJson=False))
        folder = Path(summary.reportPath).parent
        assert summary.verification is None
        assert not (folder / "path.json").exists() and not (folder / "path.redacted.json").exists()
        assert verify_proof_file(self.bundle).valid
        assert verify_proof_file(another.reportPath).valid

    def test_missing_and_malformed_records_produce_a_failed_verdict(self):
        record = self.root / "standalone.json"
        assert not verify_proof_file(record).valid
        for data in (b"null", b"[]", b"invalid"):
            record.write_bytes(data)
            result = verify_proof_file(record)
            assert not result.valid and not result.verifiedFiles
