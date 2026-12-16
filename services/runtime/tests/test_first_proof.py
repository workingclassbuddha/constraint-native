"""End-to-end checks for the account-free documentation entry point."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def run_demo(out: Path, real_state: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(ROOT / "bin" / "constraint-native"), "demo", "first-proof", "--out", out.name],
        cwd=out.parent,
        env=os.environ | {
            "CNA_PYTHON": sys.executable,
            "PYTHONPATH": str(ROOT / "services" / "runtime"),
            "CNA_STATE_DIR": str(real_state),
            "CNA_SQLITE_PATH": str(real_state / "should-not-exist.db"),
            "CNA_ED25519_SIGNING_KEY": "ignored-before-any-runtime-import",
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_first_proof_uses_fresh_state_and_keeps_only_public_evidence(tmp_path):
    out, state = tmp_path / "my first proof", tmp_path / "original state"
    result = run_demo(out, state)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "Two signed trial decisions verified" in result.stdout
    assert not state.exists()
    assert {item.name for item in out.iterdir()} == {"first-proof", "public-key.json"}
    assert {item.name for item in (out / "first-proof").iterdir()} == {
        "manifest.json", "path.json", "policy-bundle.json", "report.md", "summary.json", "verification-key.json"
    }
    path = json.loads((out / "first-proof" / "path.json").read_text(encoding="utf-8"))
    assert [event["policyDecision"]["allowed"] for event in path["events"]] == [True, False]
    assert all(event["data"]["fixture"] and not event["data"]["executed"] for event in path["events"])
    report = (out / "first-proof" / "report.md").read_text(encoding="utf-8")
    assert "Stored event chain (before export): valid" in report
    assert "To verify the finished bundle and its seal" in report


def test_first_proof_does_not_overwrite_an_existing_output(tmp_path):
    out = tmp_path / "receipt"
    out.mkdir()
    (out / "original").write_text("keep me", encoding="utf-8")
    result = run_demo(out, tmp_path / "original state")
    assert result.returncode != 0
    assert [item.name for item in out.iterdir()] == ["original"]


def test_report_only_export_explains_why_it_is_not_a_complete_bundle(tmp_path):
    from runtime.first_proof import RECORD

    env = {
        "PATH": os.defpath,
        "HOME": str(tmp_path),
        "PYTHONPATH": str(ROOT / "services" / "runtime"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "CNA_STATE_DIR": str(tmp_path / "state"),
        "CNA_SQLITE_PATH": str(tmp_path / "state" / "fixture.db"),
        "CNA_TRUST_BACKEND": "file",
        "CNA_TRUST_PATH": str(tmp_path / "trust" / "fixture.key"),
        "CNA_WORKSPACE_ROOT": str(tmp_path),
    }
    subprocess.run([sys.executable, "-c", RECORD], cwd=tmp_path, env=env,
                   capture_output=True, check=True, timeout=30)
    out = tmp_path / "report-only"
    subprocess.run([sys.executable, "-m", "runtime.cli", "report", "proof", "first-proof",
                    "--out", str(out), "--no-raw-json"], cwd=tmp_path, env=env,
                   capture_output=True, check=True, timeout=30)
    report = (out / "first-proof" / "report.md").read_text(encoding="utf-8")
    assert "Stored event chain (before export): valid" in report
    assert "This report-only export omits the signed path" in report
    assert not (out / "first-proof" / "path.json").exists()
