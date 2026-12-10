from __future__ import annotations

import fnmatch

from .schemas import PolicyBundle, PolicyDecision, PolicyEvaluationRequest, PolicyRule
from .path_safety import normalize_policy_path, scope_contains
from .signing import DEFAULT_SIGNER, key_fingerprint, sha256_json, sign_json, signature_algorithm, verify_json_signature
from .storage import RunStore


DEFAULT_POLICY_BUNDLE_ID = "constraint.native.default"


def default_policy_bundle() -> PolicyBundle:
    bundle = PolicyBundle(
        bundleId=DEFAULT_POLICY_BUNDLE_ID,
        name="Constraint Native Default Safety Kernel Policy",
        version="1.0.0",
        defaultDecision="deny",
        rules=[
            PolicyRule(ruleId="allow-governed-read", effect="allow", subjects=["agent:*", "plugin:*", "mcp:*"], actions=["mcp.tool.call", "plugin.tool.call", "workspace.read"], pathScopes=[".", "./"], riskTags=["read"], reason="allow governed workspace reads"),
            PolicyRule(ruleId="deny-network-default", effect="deny", subjects=["*"], actions=["network.request", "mcp.tool.call"], riskTags=["network", "network_denied"], reason="network egress is denied by default"),
            PolicyRule(ruleId="deny-write-default", effect="deny", subjects=["*"], actions=["workspace.write", "mcp.tool.call"], riskTags=["write", "sandbox_denied"], reason="workspace writes require explicit approval and sandbox evidence"),
            PolicyRule(ruleId="deny-memory-taint", effect="deny", subjects=["*"], actions=["memory.write"], riskTags=["memory", "tainted", "secret"], reason="tainted or secret-bearing memory cannot persist"),
        ],
    )
    return sign_policy_bundle(bundle)


def sign_policy_bundle(bundle: PolicyBundle) -> PolicyBundle:
    bundle = bundle.model_copy(update={"signer": DEFAULT_SIGNER, "keyFingerprint": key_fingerprint(), "signatureAlgorithm": "ed25519"})
    payload_hash = sha256_json(bundle.model_dump(mode="json", by_alias=True, exclude={"signature", "signaturePayloadHash"}))
    bundle = bundle.model_copy(update={"signaturePayloadHash": payload_hash})
    signature = sign_json(bundle.model_dump(mode="json", by_alias=True, exclude={"signature"}))
    return bundle.model_copy(update={"signature": signature, "signatureAlgorithm": signature_algorithm(signature)})


def verify_policy_bundle(bundle: PolicyBundle) -> bool:
    return bool(bundle.signature) and verify_json_signature(bundle.model_dump(mode="json", by_alias=True, exclude={"signature"}), bundle.signature)


def install_policy_bundle(store: RunStore, bundle: PolicyBundle) -> PolicyBundle:
    signed = sign_policy_bundle(bundle) if not bundle.signature else bundle
    if not verify_policy_bundle(signed):
        raise ValueError("policy bundle signature is invalid")
    return store.save_policy_bundle(signed)


def active_policy_bundle(store: RunStore, bundle_id: str | None = None) -> PolicyBundle:
    if bundle_id:
        bundle = store.load_policy_bundle(bundle_id)
        if bundle:
            return bundle
    bundles = store.list_policy_bundles()
    if bundles:
        return bundles[0]
    return store.save_policy_bundle(default_policy_bundle())


def evaluate_policy_request(store: RunStore, request: PolicyEvaluationRequest) -> PolicyDecision:
    """Evaluate a request against a policy bundle. **Deny wins**: rule order never turns a deny into an allow.

    Paths are normalised before scope checks; a relative path that escapes the workspace root is denied
    outright (Phase 1 Task 5, audit E3).
    """
    bundle = active_policy_bundle(store, request.bundleId)
    input_hash = sha256_json(request.model_dump(mode="json", by_alias=True))
    if request.targetPath and normalize_policy_path(request.targetPath) is None:
        return _signed_decision(
            request,
            allowed=False,
            reason="target path escapes the workspace root",
            bundle=bundle,
            rule=None,
            input_hash=input_hash,
        )
    matching = [rule for rule in bundle.rules if _matches(rule, request)]
    deciding = next((rule for rule in matching if rule.effect == "deny"), None) or next((rule for rule in matching if rule.effect == "allow"), None)
    if deciding is not None:
        return _signed_decision(
            request,
            allowed=deciding.effect == "allow",
            reason=deciding.reason or f"policy rule {deciding.ruleId} returned {deciding.effect}",
            bundle=bundle,
            rule=deciding,
            input_hash=input_hash,
        )
    return _signed_decision(
        request,
        allowed=bundle.defaultDecision == "allow",
        reason=f"default-{bundle.defaultDecision} from policy bundle {bundle.bundleId}",
        bundle=bundle,
        rule=None,
        input_hash=input_hash,
    )


def explicit_bundle_deny(store: RunStore, request: PolicyEvaluationRequest) -> PolicyDecision | None:
    """The active bundle's explicit deny rules, applied to live gateway calls (Phase 2.5, one policy engine).

    Returns a signed deny labelled with the bundle and rule if any deny rule matches, else None. The bundle's
    default decision is deliberately not applied: live default-deny comes from the MCP tool policy, and bundle
    allows can never override another engine's deny.
    """
    bundle = active_policy_bundle(store, request.bundleId)
    deny = next((rule for rule in bundle.rules if rule.effect == "deny" and _matches(rule, request)), None)
    if deny is None:
        return None
    input_hash = sha256_json(request.model_dump(mode="json", by_alias=True))
    return _signed_decision(request, allowed=False, reason=deny.reason or f"policy rule {deny.ruleId} returned deny", bundle=bundle, rule=deny, input_hash=input_hash)


def _signed_decision(request: PolicyEvaluationRequest, allowed: bool, reason: str, bundle: PolicyBundle, rule: PolicyRule | None, input_hash: str) -> PolicyDecision:
    from .governance import sign_policy_decision

    return sign_policy_decision(
        PolicyDecision(
            subject=request.subject,
            action=request.action,
            targetPath=request.targetPath or request.networkHost,
            allowed=allowed,
            reason=reason,
            matchedPolicy=rule.ruleId if rule else None,
            policyBundleId=bundle.bundleId,
            policyRuleId=rule.ruleId if rule else None,
            inputHash=input_hash,
            riskTags=request.riskTags,
        )
    )


def _matches(rule: PolicyRule, request: PolicyEvaluationRequest) -> bool:
    if not _any_match(request.subject, rule.subjects):
        return False
    if not _any_match(request.action, rule.actions):
        return False
    if rule.riskTags and not set(rule.riskTags).intersection(set(request.riskTags)):
        return False
    if request.targetPath and rule.pathScopes and not _path_allowed(request.targetPath, rule.pathScopes):
        return False
    if request.networkHost and rule.networkHosts and not _host_match(request.networkHost, rule.networkHosts):
        return False
    return True


def _any_match(value: str, patterns: list[str]) -> bool:
    return any(pattern == "*" or fnmatch.fnmatch(value, pattern) for pattern in patterns)


def _host_match(host: str, patterns: list[str]) -> bool:
    """Hostnames are case-insensitive and may end with a dot (fully qualified); compare them that way, so a deny
    rule for "evil.example" also stops "EVIL.EXAMPLE" and "evil.example." (Phase 3 Task 4)."""

    def canonical(value: str) -> str:
        return value.strip().lower().rstrip(".")

    return _any_match(canonical(host), [canonical(pattern) for pattern in patterns])


def _path_allowed(target: str, scopes: list[str]) -> bool:
    return any(scope_contains(target, scope) for scope in scopes)
