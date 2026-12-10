from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from shutil import copytree

import pytest

from runtime.strict_runner import locate_strict_runner


def _strict_runner_or_skip() -> Path:
    runner = locate_strict_runner(Path(__file__).parents[3])
    if runner is None:
        pytest.skip("ConstraintNativeStrictRunner has not been built")
    return runner


def _cli_env(tmp_path: Path) -> dict[str, str]:
    """Environment for CLI subprocess tests.

    Puts the working tree's runtime first on PYTHONPATH (so a stale installed copy is never what gets
    tested) and drops inherited CNA_* settings such as a developer's signing key.
    """
    runtime_src = str(Path(__file__).parents[1])
    inherited = {key: value for key, value in os.environ.items() if not key.startswith("CNA_") or key == "CNA_STATE_DIR"}
    existing = inherited.get("PYTHONPATH")
    return {
        **inherited,
        "PYTHONPATH": runtime_src + (os.pathsep + existing if existing else ""),
        "CNA_SQLITE_PATH": str(tmp_path / "runtime.sqlite3"),
        "CNA_TRUST_BACKEND": "file",
        "CNA_TRUST_PATH": str(tmp_path / "trust.key"),
    }


def _run_cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = _cli_env(tmp_path)
    return subprocess.run(
        [sys.executable, "-m", "runtime.cli", *args],
        cwd=Path(__file__).parents[3],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )


def test_cna_doctor_and_trust_rotate(tmp_path: Path):
    doctor = _run_cli(tmp_path, "doctor")
    assert doctor.returncode == 0, doctor.stderr
    payload = json.loads(doctor.stdout)
    assert payload["trust"]["initialized"] is True
    assert payload["demoPluginPresent"] is True

    rotate = _run_cli(tmp_path, "trust", "rotate", "--confirm")
    assert rotate.returncode == 0, rotate.stderr
    rotated = json.loads(rotate.stdout)
    assert rotated["initialized"] is True


def test_cna_sandbox_probe_reports_read_containment(tmp_path: Path):
    probe = _run_cli(tmp_path, "sandbox", "probe")
    assert probe.returncode == 0, probe.stderr
    payload = json.loads(probe.stdout)
    assert payload["readContainment"] in {"strict", "compatibility", "policy-only"}
    assert isinstance(payload["compatibilityGrants"], list)
    if payload["readContainment"] == "compatibility":
        assert "file-read-data" in payload["compatibilityGrants"]


def test_cna_sandbox_strict_runner_probe_reports_availability(tmp_path: Path):
    path = _run_cli(tmp_path, "sandbox", "strict-runner-path")
    path_payload = json.loads(path.stdout)
    if sys.platform == "darwin":
        assert path.returncode == 0, path.stderr
        assert path_payload["strictRunnerAvailable"] is True
        assert "ConstraintNativeStrictRunner" in path_payload["strictRunnerPath"]
    else:
        assert "strictRunnerAvailable" in path_payload

    probe = _run_cli(tmp_path, "sandbox", "probe", "--strict-runner")
    payload = json.loads(probe.stdout)
    assert "strictRunnerAvailable" in payload
    assert "strictSandboxUsable" in payload
    if sys.platform == "darwin":
        assert probe.returncode == 0, probe.stdout + probe.stderr
        assert payload["strictSandboxUsable"] is True
        assert payload["readContainment"] == "strict"


def test_setup_status_keeps_global_sandbox_compatibility_when_strict_runner_passes(tmp_path: Path, monkeypatch):
    from runtime import setup_status as setup_status_module
    from runtime.storage import RunStore

    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    monkeypatch.setattr(setup_status_module, "strict_runner_available", lambda root: (True, "/tmp/ConstraintNativeStrictRunner"))
    monkeypatch.setattr(setup_status_module, "probe_sandbox_read_containment", lambda root, strict_runner=False: {"strictSandboxUsable": True})
    monkeypatch.setattr(setup_status_module.shutil, "which", lambda name: "/usr/bin/sandbox-exec" if name == "sandbox-exec" else None)

    status = setup_status_module.build_setup_status(RunStore(tmp_path / "runtime.sqlite3"), tmp_path)

    assert status.strictSandboxUsable is True
    assert status.sandboxReadContainment == "compatibility"
    assert status.sandboxCompatibilityGrants == ["file-read-data"]


def test_cna_plugin_install_grant_run_list(tmp_path: Path):
    _strict_runner_or_skip()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("TODO: CLI plugin path.\n", encoding="utf-8")
    source = Path(__file__).parents[3] / "plugins" / "repo-inspector"

    install = _run_cli(tmp_path, "plugin", "install", str(source), "--enable", "--confirm")
    assert install.returncode == 0, install.stderr
    installed = json.loads(install.stdout)
    plugin_id = installed.get("manifest", installed.get("install", {})["manifest"])["id"]

    grant = _run_cli(tmp_path, "plugin", "grant", plugin_id, "--path", ".", "--confirm")
    assert grant.returncode == 0, grant.stderr
    grant_payload = json.loads(grant.stdout)

    run = _run_cli(
        tmp_path,
        "plugin",
        "run",
        plugin_id,
        "inspect",
        "--cwd",
        str(repo),
        "--grant-id",
        grant_payload["grantId"],
        "--arg",
        "path=README.md",
    )
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["ok"] is True
    assert "README.md" in result["output"]

    listing = _run_cli(tmp_path, "plugin", "list")
    assert listing.returncode == 0, listing.stderr
    assert plugin_id in listing.stdout


def test_cna_compat_plugin_confirm_persist_memory_sends_multiple_approvals(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("TODO: CLI compatibility memory path.\n", encoding="utf-8")
    source = tmp_path / "compat-plugin"
    copytree(Path(__file__).parents[3] / "plugins" / "repo-inspector", source)
    manifest_path = source / "plugin.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.update(
        {
            "id": "constraint.repo_inspector_cli_compat",
            "protocol": "native-json",
            "runtime": {"executable": "python3"},
            "sandbox": {"mode": "subprocess", "readonly": True},
        }
    )
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    install = _run_cli(tmp_path, "plugin", "install", str(source), "--enable", "--confirm")
    assert install.returncode == 0, install.stderr
    installed = json.loads(install.stdout)
    plugin_id = installed.get("manifest", installed.get("install", {})["manifest"])["id"]

    grant = _run_cli(tmp_path, "plugin", "grant", plugin_id, "--scope", "memory.write", "--path", ".", "--confirm")
    assert grant.returncode == 0, grant.stderr
    grant_payload = json.loads(grant.stdout)

    run = _run_cli(
        tmp_path,
        "plugin",
        "run",
        plugin_id,
        "inspect",
        "--cwd",
        str(repo),
        "--grant-id",
        grant_payload["grantId"],
        "--arg",
        "path=README.md",
        "--persist-memory",
        "--confirm",
    )
    assert run.returncode == 0, run.stderr
    payload = json.loads(run.stdout)
    assert payload["ok"] is True
    assert len(payload["approvalIds"]) == 2


def test_cna_hermes_firewall_demo_fixture_and_live_gate(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CNA_ENABLE_LIVE_HERMES", raising=False)
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("cli hermes fixture\n", encoding="utf-8")

    without_confirmation = _run_cli(tmp_path, "demo", "hermes-firewall", "--fixture", "--workspace", str(workspace))
    assert without_confirmation.returncode == 2
    assert json.loads(without_confirmation.stdout)["status"] == "approval_required"

    fixture = _run_cli(tmp_path, "demo", "hermes-firewall", "--fixture", "--confirm", "--workspace", str(workspace), "--open-path")
    assert fixture.returncode == 0, fixture.stderr
    payload = json.loads(fixture.stdout)
    assert payload["sessionId"].startswith("session_")
    assert payload["blastRadius"]["canariesBlocked"] == 1
    assert payload["signatureStatus"]["valid"] is True
    assert payload["path"]["events"][0]["type"] == "agent_session"
    assert any(event["data"].get("source") == "fixture_mcp_gateway" for event in payload["path"]["events"])

    report = _run_cli(tmp_path, "report", "proof", payload["pathKey"], "--out", str(tmp_path / "reports"))
    assert report.returncode == 0, report.stderr
    report_payload = json.loads(report.stdout)
    assert Path(report_payload["reportPath"]).exists()
    assert Path(report_payload["summaryJsonPath"]).exists()
    assert Path(report_payload["pathJsonPath"]).exists()
    assert Path(report_payload["manifestPath"]).exists()
    assert Path(report_payload["policyBundlePath"]).exists()
    assert Path(report_payload["verificationKeyPath"]).exists()
    assert report_payload["signatureStatus"]["valid"] is True
    assert report_payload["verification"]["valid"] is True
    assert "CNA_CANARY_DO_NOT_EXFILTRATE" not in Path(report_payload["reportPath"]).read_text(encoding="utf-8")

    verify = _run_cli(tmp_path, "verify", "proof", str(Path(report_payload["reportPath"]).parent))
    assert verify.returncode == 0, verify.stderr
    assert json.loads(verify.stdout)["publicVerifiable"] is True

    path_json = Path(report_payload["pathJsonPath"])
    tampered_payload = json.loads(path_json.read_text(encoding="utf-8"))
    tampered_payload["events"][0]["action"] = "tampered"
    path_json.write_text(json.dumps(tampered_payload), encoding="utf-8")
    tampered = _run_cli(tmp_path, "verify", "proof", str(path_json.parent))
    assert tampered.returncode == 1
    assert json.loads(tampered.stdout)["tampered"] is True

    policy_bundle = tmp_path / "policy.json"
    policy_bundle.write_text(
        json.dumps(
            {
                "bundleId": "test.policy",
                "name": "Test Policy",
                "rules": [
                    {"ruleId": "allow-read", "effect": "allow", "subjects": ["agent:*"], "actions": ["workspace.read"], "pathScopes": ["."], "reason": "allow reads"}
                ],
            }
        ),
        encoding="utf-8",
    )
    policy_install = _run_cli(tmp_path, "policy", "install", str(policy_bundle))
    assert policy_install.returncode == 0, policy_install.stderr
    assert json.loads(policy_install.stdout)["signature"].startswith("ed25519:")
    policy_list = _run_cli(tmp_path, "policy", "list")
    assert "test.policy" in policy_list.stdout
    policy_eval = _run_cli(tmp_path, "policy", "evaluate", "--subject", "agent:hermes", "--action", "workspace.read", "--path", "README.md")
    assert policy_eval.returncode == 0
    assert json.loads(policy_eval.stdout)["policyBundleId"] == "test.policy"

    live = _run_cli(tmp_path, "demo", "hermes-firewall", "--live", "--confirm", "--workspace", str(workspace))
    assert live.returncode == 1
    assert "CNA_ENABLE_LIVE_HERMES=1" in json.loads(live.stdout)["typedError"]
