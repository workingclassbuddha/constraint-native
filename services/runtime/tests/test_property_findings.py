"""Regressions for bugs the property tests found (Phase 3 Task 4). Each one let a rule or a check be dodged.

1. A double leading slash: posixpath.normpath keeps exactly two ("//etc" stays "//etc"), but on Linux and macOS
   it is the same directory as "/etc". A deny scope of "/etc" didn't contain "//etc/passwd".
2. Host rules were case-sensitive (fnmatch) and didn't allow for a trailing dot, so a deny rule for
   "evil.example" didn't stop "EVIL.EXAMPLE" or "evil.example.".
3. path.json's own rootHash wasn't checked (only the manifest's), so it could be changed and still verify.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from runtime.path_safety import normalize_policy_path, scope_contains
from runtime.policy import evaluate_policy_request, explicit_bundle_deny, sign_policy_bundle
from runtime.schemas import PathEvent, PolicyBundle, PolicyEvaluationRequest, PolicyRule
from runtime.storage import RunStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    return RunStore(tmp_path / "runtime.sqlite3")


def _install(store: RunStore, *rules: PolicyRule) -> None:
    store.save_policy_bundle(sign_policy_bundle(PolicyBundle(bundleId="findings", name="findings", version="1", defaultDecision="allow", rules=list(rules))))


@pytest.mark.parametrize("written", ["//etc/passwd", "//etc//passwd", "//etc/./passwd"])
def test_a_double_leading_slash_is_the_same_absolute_path(written: str):
    assert normalize_policy_path(written) == "/etc/passwd"
    assert scope_contains(written, "/etc")
    assert scope_contains("/etc/passwd", "//etc")


def test_a_double_leading_slash_cannot_dodge_an_absolute_deny_rule(store: RunStore):
    _install(store, PolicyRule(ruleId="deny-etc", effect="deny", actions=["tool.read"], pathScopes=["/etc"]))
    request = PolicyEvaluationRequest(subject="agent:t", action="tool.read", targetPath="//etc/passwd", bundleId="findings")

    assert evaluate_policy_request(store, request).allowed is False
    assert explicit_bundle_deny(store, request) is not None


@pytest.mark.parametrize("written", ["EVIL.EXAMPLE", "Evil.Example", "evil.example.", "EVIL.example."])
def test_a_host_deny_rule_ignores_case_and_a_trailing_dot(store: RunStore, written: str):
    _install(store, PolicyRule(ruleId="deny-host", effect="deny", actions=["network.request"], networkHosts=["evil.example"]))
    request = PolicyEvaluationRequest(subject="agent:t", action="network.request", networkHost=written, bundleId="findings")

    assert evaluate_policy_request(store, request).allowed is False
    assert explicit_bundle_deny(store, request) is not None


def test_a_wildcard_host_rule_ignores_case_too(store: RunStore):
    _install(store, PolicyRule(ruleId="deny-sub", effect="deny", actions=["network.request"], networkHosts=["*.evil.example"]))
    request = PolicyEvaluationRequest(subject="agent:t", action="network.request", networkHost="API.Evil.Example", bundleId="findings")

    assert evaluate_policy_request(store, request).allowed is False


def test_path_json_root_hash_must_match_the_events(store: RunStore, tmp_path: Path):
    from runtime.proof import verify_proof_file
    from runtime.reports import export_proof_report
    from runtime.schemas import ProofReportRequest

    for action in ("launch", "shutdown"):
        store.append_path_event(PathEvent(runId="root_run", sequence=store.next_path_sequence("root_run"), type="policy_decision", subject="t", action=action, data={}))
    report = export_proof_report(store, ProofReportRequest(pathKey="root_run", outDir=str(tmp_path / "reports"), includeRawJson=True), tmp_path)
    copy = tmp_path / "edited"
    shutil.copytree(Path(report.reportPath).parent, copy)
    payload = json.loads((copy / "path.json").read_text(encoding="utf-8"))
    payload["rootHash"] = "0" * 64
    (copy / "path.json").write_text(json.dumps(payload), encoding="utf-8")

    result = verify_proof_file(copy)

    assert not result.valid and result.tampered
