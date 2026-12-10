"""Phase 1 Task 5: deny wins, paths are normalised before scope checks, decisions are labelled honestly.

Threats T-K4 (proof misstates policy source); claims C-G2, C-G3, C-G5. Reproduces audit experiment E3.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from runtime.governance import evaluate_path_policy, sign_capability
from runtime.policy import evaluate_policy_request, install_policy_bundle
from runtime.schemas import CapabilityGrant, PolicyBundle, PolicyEvaluationRequest, PolicyRule
from runtime.storage import RunStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    return RunStore(tmp_path / "runtime.sqlite3")


def _request(tags: list[str], path: str = ".", action: str = "mcp.tool.call") -> PolicyEvaluationRequest:
    return PolicyEvaluationRequest(subject="agent:hermes", action=action, targetPath=path, riskTags=tags)


# --- deny wins --------------------------------------------------------------------------------


@pytest.mark.parametrize("tags,rule", [(["read", "network"], "deny-network-default"), (["read", "write"], "deny-write-default")])
def test_default_bundle_deny_beats_earlier_allow(store: RunStore, tags: list[str], rule: str):
    decision = evaluate_policy_request(store, _request(tags))

    assert decision.allowed is False
    assert decision.policyRuleId == rule


def test_plain_read_is_still_allowed(store: RunStore):
    decision = evaluate_policy_request(store, _request(["read"], "src/app.py"))

    assert decision.allowed is True
    assert decision.policyRuleId == "allow-governed-read"


@pytest.mark.parametrize("deny_first", [True, False])
def test_rule_order_does_not_change_the_outcome(store: RunStore, deny_first: bool):
    allow = PolicyRule(ruleId="allow-all", effect="allow", subjects=["*"], actions=["*"], reason="allow")
    deny = PolicyRule(ruleId="deny-secrets", effect="deny", subjects=["*"], actions=["*"], pathScopes=["secrets"], reason="no secrets")
    rules = [deny, allow] if deny_first else [allow, deny]
    install_policy_bundle(store, PolicyBundle(bundleId=f"order.{deny_first}", name="order", rules=rules, defaultDecision="deny"))

    decision = evaluate_policy_request(store, PolicyEvaluationRequest(subject="agent:x", action="workspace.read", targetPath="secrets/key.txt", bundleId=f"order.{deny_first}"))

    assert decision.allowed is False
    assert decision.policyRuleId == "deny-secrets"


# --- path normalisation in the bundle engine --------------------------------------------------


@pytest.mark.parametrize("path", ["../outside.txt", "src/../../outside.txt", "./../x", "/etc/passwd"])
def test_bundle_allow_rule_does_not_match_escaping_paths(store: RunStore, path: str):
    decision = evaluate_policy_request(store, _request(["read"], path))

    assert decision.allowed is False


def test_bundle_deny_scope_matches_after_normalisation(store: RunStore):
    deny = PolicyRule(ruleId="deny-secrets", effect="deny", subjects=["*"], actions=["*"], pathScopes=["secrets"], reason="no secrets")
    allow = PolicyRule(ruleId="allow-all", effect="allow", subjects=["*"], actions=["*"], reason="allow")
    install_policy_bundle(store, PolicyBundle(bundleId="norm", name="norm", rules=[allow, deny], defaultDecision="deny"))

    decision = evaluate_policy_request(store, PolicyEvaluationRequest(subject="agent:x", action="workspace.read", targetPath="docs/../secrets/./key.txt", bundleId="norm"))

    assert decision.allowed is False
    assert decision.policyRuleId == "deny-secrets"


# --- path normalisation in capability-grant checks --------------------------------------------


def _grant(paths: list[str]) -> CapabilityGrant:
    return sign_capability(CapabilityGrant(subject="plugin:x", capability="workspace.read", scopes=["workspace.read"], pathPolicies=paths))


@pytest.mark.parametrize("path", ["../outside.txt", "a/../../outside.txt", "/etc/passwd"])
def test_capability_grant_on_workspace_root_rejects_escapes(store: RunStore, path: str):
    decision = evaluate_path_policy(_grant(["."]), "workspace.read", path)

    assert decision.allowed is False


def test_capability_grant_scope_is_checked_after_normalisation(store: RunStore):
    grant = _grant(["src"])

    assert evaluate_path_policy(grant, "workspace.read", "src/./ok.py").allowed is True
    assert evaluate_path_policy(grant, "workspace.read", "src/../secrets/key.txt").allowed is False
    assert evaluate_path_policy(grant, "workspace.read", "srcevil/x.py").allowed is False


# --- honest labels ----------------------------------------------------------------------------


def test_capability_decisions_are_not_attributed_to_an_unevaluated_bundle(store: RunStore):
    decision = evaluate_path_policy(_grant(["."]), "workspace.read", "README.md")

    assert decision.policyBundleId is None
    assert decision.policyRuleId == "capability-grant"


def test_bundle_decisions_keep_their_bundle_and_rule(store: RunStore):
    decision = evaluate_policy_request(store, _request(["read"], "README.md"))

    assert decision.policyBundleId == "constraint.native.default"
    assert decision.policyRuleId == "allow-governed-read"
