"""Property-based tests (Phase 3 Task 4): path safety, policy matching, the secret scanner, and proof tampering.

Each property is checked against an independent oracle or an invariant, over generated inputs, rather than a few
hand-picked examples.
"""

from __future__ import annotations

import shutil
import tempfile
import unicodedata
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from runtime.path_safety import normalize_policy_path, scope_contains
from runtime.secrets import CANARY_PREFIX, scan_secrets

SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])

# --- path safety ----------------------------------------------------------------------------------------------

SEGMENTS = st.sampled_from(["a", "b", "src", "secrets", "src2", "..", ".", "", "café", "café", "x y"])
SEPARATORS = st.sampled_from(["/", "\\"])


@st.composite
def paths(draw, absolute: bool | None = None) -> str:
    parts = draw(st.lists(SEGMENTS, min_size=0, max_size=7))
    separator = draw(SEPARATORS)
    body = separator.join(parts)
    lead = draw(st.booleans()) if absolute is None else absolute
    return ("/" + body) if lead else body


def _oracle_parts(path: str) -> tuple[bool, list[str]] | None:
    """Resolve a path by walking its components; None if a relative path climbs above its root."""
    value = unicodedata.normalize("NFC", path.replace("\\", "/"))
    absolute = value.startswith("/")
    stack: list[str] = []
    for part in value.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if stack:
                stack.pop()
            elif not absolute:
                return None
            continue
        stack.append(part)
    return absolute, stack


@SETTINGS
@given(target=paths(), scope=paths())
def test_scope_contains_agrees_with_a_component_walk(target: str, scope: str):
    resolved_target, resolved_scope = _oracle_parts(target), _oracle_parts(scope)
    if resolved_target is None or resolved_scope is None:
        expected = False
    else:
        (target_abs, target_parts), (scope_abs, scope_parts) = resolved_target, resolved_scope
        expected = target_abs == scope_abs and target_parts[: len(scope_parts)] == scope_parts
    assert scope_contains(target, scope) == expected


@SETTINGS
@given(target=paths(absolute=False))
def test_a_relative_path_that_climbs_out_never_satisfies_the_workspace_scope(target: str):
    if _oracle_parts(target) is None:
        assert normalize_policy_path(target) is None
        assert not scope_contains(target, ".")


@SETTINGS
@given(target=paths(), scope=paths())
def test_composed_and_decomposed_unicode_are_the_same_path(target: str, scope: str):
    nfc, nfd = unicodedata.normalize("NFC", target), unicodedata.normalize("NFD", target)
    assert scope_contains(nfc, scope) == scope_contains(nfd, scope)


@SETTINGS
@given(name=st.text(alphabet="abcdefgh", min_size=1, max_size=6), suffix=st.text(alphabet="0123456789xyz", min_size=1, max_size=4))
def test_a_sibling_with_a_shared_prefix_is_not_inside_the_scope(name: str, suffix: str):
    assert not scope_contains(f"{name}{suffix}/file", name)
    assert scope_contains(f"{name}/file", name)


# --- policy matching --------------------------------------------------------------------------------------------

ACTIONS = ["tool.read", "tool.write", "network.request", "mcp.tool.call"]
HOSTS = ["api.example.com", "evil.example", "cdn.example.com", "localhost"]


@st.composite
def rules(draw):
    from runtime.schemas import PolicyRule

    count = draw(st.integers(min_value=1, max_value=6))
    out = []
    for index in range(count):
        out.append(
            PolicyRule(
                ruleId=f"r{index}",
                effect=draw(st.sampled_from(["allow", "deny"])),
                actions=draw(st.lists(st.sampled_from([*ACTIONS, "tool.*", "*"]), min_size=1, max_size=2)),
                pathScopes=draw(st.lists(st.sampled_from(["src", "secrets", ".", "/etc"]), max_size=2)),
                networkHosts=draw(st.lists(st.sampled_from([*HOSTS, "*.example.com"]), max_size=2)),
            )
        )
    return out


@pytest.fixture(scope="module")
def policy_store(tmp_path_factory):
    import os

    from runtime.storage import RunStore

    root = tmp_path_factory.mktemp("policy")
    os.environ["CNA_TRUST_BACKEND"] = "file"
    os.environ["CNA_TRUST_PATH"] = str(root / "trust.key")
    return RunStore(root / "runtime.sqlite3")


def _decide(store, bundle_rules, request) -> bool:
    from runtime.policy import evaluate_policy_request, sign_policy_bundle
    from runtime.schemas import PolicyBundle

    bundle = sign_policy_bundle(PolicyBundle(bundleId="prop", name="prop", version="1", defaultDecision="allow", rules=bundle_rules))
    store.save_policy_bundle(bundle)
    return evaluate_policy_request(store, request.model_copy(update={"bundleId": "prop"})).allowed


@settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(bundle_rules=rules(), action=st.sampled_from(ACTIONS), target=st.sampled_from([None, "src/app.py", "secrets/key", "/etc/passwd", "src/../secrets/key"]), data=st.data())
def test_deny_wins_and_rule_order_never_matters(policy_store, bundle_rules, action, target, data):
    from runtime.policy import _matches
    from runtime.schemas import PolicyEvaluationRequest

    request = PolicyEvaluationRequest(subject="agent:prop", action=action, targetPath=target)
    allowed = _decide(policy_store, bundle_rules, request)
    if any(rule.effect == "deny" and _matches(rule, request) for rule in bundle_rules):
        assert not allowed
    shuffled = data.draw(st.permutations(bundle_rules))
    assert _decide(policy_store, list(shuffled), request) == allowed


def _host_variants():
    return st.tuples(st.sampled_from(["evil.example", "api.example.com"]), st.sampled_from(["lower", "upper", "title", "trailing-dot"]))


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(variant=_host_variants())
def test_a_host_deny_rule_matches_however_the_host_is_written(policy_store, variant):
    """Hostnames are case-insensitive and may carry a trailing dot; a deny rule must not be dodged by either."""
    from runtime.schemas import PolicyEvaluationRequest, PolicyRule

    host, style = variant
    written = {"lower": host, "upper": host.upper(), "title": host.title(), "trailing-dot": host + "."}[style]
    deny = PolicyRule(ruleId="deny-host", effect="deny", actions=["network.request"], networkHosts=[host])
    request = PolicyEvaluationRequest(subject="agent:prop", action="network.request", networkHost=written)
    assert not _decide(policy_store, [deny], request)


# --- secret scanner ---------------------------------------------------------------------------------------------

SUFFIX = st.text(alphabet="abcdef0123456789", min_size=10, max_size=24)
FILLER = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=40)


def _disguise(draw, value: str) -> str:
    cased = "".join(char.upper() if draw(st.booleans()) else char.lower() for char in value)
    separator = draw(st.sampled_from(["_", "-", ".", ""]))
    return cased.replace("_", separator)


@SETTINGS
@given(data=st.data(), suffix=SUFFIX, before=FILLER, after=FILLER)
def test_a_disguised_canary_never_survives_redaction(data, suffix: str, before: str, after: str):
    assume(suffix not in before.lower() and suffix not in after.lower())  # only the canary may carry it
    canary = _disguise(data.draw, CANARY_PREFIX + suffix)
    redacted = scan_secrets(f"{before} {canary} {after}").redactedText
    assert suffix not in redacted.lower()


@SETTINGS
@given(data=st.data(), seed=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=8, max_size=20), before=FILLER, after=FILLER)
def test_a_session_canary_value_never_survives_redaction(data, seed: str, before: str, after: str):
    assume(seed[4:] not in before.lower() and seed[4:] not in after.lower())
    value = f"{seed[:4]}-{seed[4:]}"
    leaked = _disguise(data.draw, value.replace("-", "_"))
    redacted = scan_secrets(f"{before} {leaked} {after}", {"session": value}).redactedText
    assert seed[4:] not in redacted.lower()


@SETTINGS
@given(text=FILLER, suffix=SUFFIX)
def test_redaction_is_idempotent(text: str, suffix: str):
    once = scan_secrets(f"{text} {CANARY_PREFIX}{suffix} AKIA{suffix.upper()[:16].ljust(16, 'A')}").redactedText
    assert scan_secrets(once).redactedText == once


@SETTINGS
@given(text=st.text(max_size=400))
def test_the_scanner_handles_any_text(text: str):
    result = scan_secrets(text)
    assert result.clean == (not result.spans)


# --- proof tampering --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def proof_bundle(tmp_path_factory) -> Path:
    import os

    from runtime.reports import export_proof_report
    from runtime.schemas import PathEvent, ProofReportRequest
    from runtime.storage import RunStore

    root = tmp_path_factory.mktemp("proof")
    os.environ["CNA_TRUST_BACKEND"] = "file"
    os.environ["CNA_TRUST_PATH"] = str(root / "trust.key")
    store = RunStore(root / "runtime.sqlite3")
    for action, data in [("launch", {"status": "executed"}), ("tool:network/request", {"status": "blocked", "url": "https://example.com"}), ("shutdown", {"status": "executed"})]:
        store.append_path_event(PathEvent(runId="prop_proof", sequence=store.next_path_sequence("prop_proof"), type="policy_decision", subject="prop", action=action, data=data))
    report = export_proof_report(store, ProofReportRequest(pathKey="prop_proof", outDir=str(root / "reports"), includeRawJson=True), root)
    return Path(report.reportPath).parent


@settings(max_examples=250, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(position=st.floats(min_value=0, max_value=1, exclude_max=True), replacement=st.integers(min_value=32, max_value=126))
def test_any_single_byte_change_to_the_event_chain_is_rejected(proof_bundle: Path, position: float, replacement: int):
    from runtime.proof import verify_proof_file

    original = (proof_bundle / "path.json").read_bytes()
    index = int(position * len(original))
    assume(original[index] != replacement)
    tampered_bytes = original[:index] + bytes([replacement]) + original[index + 1 :]
    from runtime.proof import UNSIGNED_PATH_FIELDS
    from runtime.schemas import ExecutionPath

    try:
        tampered = ExecutionPath.model_validate_json(tampered_bytes)
    except (ValueError, UnicodeDecodeError):
        return  # not a proof any more: parsing rejects it before verification
    before = ExecutionPath.model_validate_json(original).model_dump(mode="json")
    after = tampered.model_dump(mode="json")
    assume(after != before)  # whitespace, or a spelling that parses to the same value, doesn't change the proof
    changed = {key for key in before if before[key] != after[key]}

    workdir = Path(tempfile.mkdtemp())
    try:
        copy = workdir / "bundle"
        shutil.copytree(proof_bundle, copy)
        (copy / "path.json").write_bytes(tampered_bytes)
        try:
            result = verify_proof_file(copy)
        except Exception:
            return  # rejected by raising
        if changed <= set(UNSIGNED_PATH_FIELDS):
            # Documented limit: these come from the run record. The result must say they aren't signed.
            assert changed <= set(result.unsignedFields)
        else:
            assert not result.valid, f"byte {index} -> {chr(replacement)!r} changed {sorted(changed)} and still verified"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
