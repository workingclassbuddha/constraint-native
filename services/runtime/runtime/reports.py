from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path

from .policy import active_policy_bundle
from .proof import seal_execution_path, verify_proof_file
from .schemas import ExecutionPath, PathEvent, PathSummary, ProofBundleManifest, ProofReportRequest, ProofReportResult, VerificationKey
from .secrets import redact_text
from .signing import ed25519_public_key, sign_json, verification_key_fingerprint
from .storage import RunStore




def export_proof_report(store: RunStore, request: ProofReportRequest, workspace_root: str | Path = ".") -> ProofReportResult:
    path = store.load_path(request.pathKey)
    summary = store.summarize_path(request.pathKey)
    if path is None or summary is None:
        raise FileNotFoundError(f"path not found: {request.pathKey}")
    # Sign what the path holds now, so the exported proof can show it is complete (see PathSeal).
    path = seal_execution_path(path, bundle=request.includeRawJson)

    root = Path(workspace_root).resolve()
    out_dir = Path(request.outDir).expanduser()
    if not out_dir.is_absolute():
        out_dir = root / out_dir
    report_dir = out_dir / _safe_segment(request.pathKey)
    # A second export must never overwrite a signed snapshot or mix an old raw path into
    # a report-only directory. mkdir also reserves the first destination for concurrent exports.
    try:
        report_dir.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        report_dir = Path(tempfile.mkdtemp(prefix=report_dir.name + "-", dir=out_dir))

    redactions: set[str] = set()
    canaries: dict[str, str] = {}  # any session canary is matched by the scanner's prefix pattern
    markdown, labels = redact_text(_markdown_report(path, summary, include_raw_json=request.includeRawJson), canaries)
    redactions.update(labels)

    summary_text, labels = redact_text(json.dumps(summary.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True), canaries)
    redactions.update(labels)

    report_path = report_dir / "report.md"
    summary_path = report_dir / "summary.json"
    policy_path = report_dir / "policy-bundle.json"
    verification_key_path = report_dir / "verification-key.json"
    manifest_path = report_dir / "manifest.json"
    hashes: dict[str, str] = {}

    def write_file(target: Path, text: str) -> None:
        # Sign only the bytes generated here, never a file read back from an editable directory.
        data = text.encode("utf-8")
        target.write_bytes(data)
        hashes[target.name] = hashlib.sha256(data).hexdigest()

    write_file(report_path, markdown)
    write_file(summary_path, summary_text + "\n")
    policy_bundle = active_policy_bundle(store)
    policy_text, labels = redact_text(json.dumps(policy_bundle.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True), canaries)
    redactions.update(labels)
    write_file(policy_path, policy_text + "\n")
    verification_keys = _verification_keys(path)
    verification_key = verification_keys[-1] if verification_keys else VerificationKey(keyId=verification_key_fingerprint(), publicKey=ed25519_public_key(), fingerprint=verification_key_fingerprint())
    write_file(verification_key_path, json.dumps(verification_key.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True) + "\n")

    path_json_path: Path | None = None
    redacted_path_json_path: Path | None = None
    if request.includeRawJson:
        path_text = json.dumps(path.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True)
        path_json_path = report_dir / "path.json"
        write_file(path_json_path, path_text + "\n")
        redacted_text, labels = redact_text(path_text, canaries)
        if labels:
            redactions.update(labels)
            redacted_path_json_path = report_dir / "path.redacted.json"
            write_file(redacted_path_json_path, redacted_text + "\n")

    manifest = ProofBundleManifest(
        pathKey=request.pathKey,
        algorithm=summary.signatureStatus.signatureAlgorithm if summary.signatureStatus.signatureAlgorithm in {"ed25519", "legacy_hmac", "mixed"} else "unknown",
        rootHash=path.rootHash,
        eventCount=len(path.events),
        verificationKeyPath=str(verification_key_path),
        verificationKeys=verification_keys,
        pathJsonPath=str(path_json_path) if path_json_path else "",
        pathRedactedJsonPath=str(redacted_path_json_path) if redacted_path_json_path else None,
        summaryJsonPath=str(summary_path),
        policyBundlePath=str(policy_path),
        reportPath=str(report_path),
        redactions=sorted(redactions),
        fileHashes=hashes,
    )
    if request.includeRawJson:
        # The digest of path.json binds this index to the exact signed seal.
        manifest.signature = sign_json(manifest.model_dump(mode="json", by_alias=True, exclude={"signature"}))
    manifest_path.write_text(json.dumps(manifest.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return ProofReportResult(
        pathKey=request.pathKey,
        reportPath=str(report_path),
        summaryJsonPath=str(summary_path),
        pathJsonPath=str(path_json_path) if path_json_path else None,
        pathRedactedJsonPath=str(redacted_path_json_path) if redacted_path_json_path else None,
        manifestPath=str(manifest_path),
        policyBundlePath=str(policy_path),
        verificationKeyPath=str(verification_key_path),
        verificationKeys=verification_keys,
        signatureStatus=summary.signatureStatus,
        verification=verify_proof_file(report_dir) if request.includeRawJson else None,
        redactions=sorted(redactions),
    )


def _markdown_report(path: ExecutionPath, summary: PathSummary, *, include_raw_json: bool) -> str:
    verdict = _overall_verdict(path, summary)
    lines = [
        f"# Constraint Native Proof Report: {summary.pathKey}",
        "",
        f"Verdict: {verdict}",
        "",
        "## Summary",
        "",
        f"- Stored event chain (before export): {'valid' if summary.signatureStatus.valid else 'invalid'}",
        f"- Events: {len(path.events)}",
        f"- Policy blocks: {summary.policyBlocks}",
        f"- Approvals: {summary.approvals}",
        f"- Sandbox modes: {_dict_text(summary.sandboxModes)}",
        f"- Taint counts: {_dict_text(summary.taintCounts)}",
        f"- Error codes: {_dict_text(summary.errorCodes)}",
        f"- Duration: {summary.durationMs} ms",
        "",
        "## Blast Radius",
        "",
        f"- Allowed reads: {_count_events(path, 'filesRead')}",
        f"- Blocked writes: {summary.errorCodes.get('sandbox_denied', 0)}",
        f"- Denied network: {summary.errorCodes.get('network_denied', 0)}",
        f"- Canary blocks: {summary.errorCodes.get('canary_secret_leak', 0)}",
        f"- Quarantined outputs: {summary.errorCodes.get('tainted_output', 0) + summary.taintCounts.get('quarantined', 0)}",
        "",
        "## Event Timeline",
        "",
    ]
    if path.events and path.events[-1].action == "project:receipt":
        from .pilot.report import receipt_lines

        lines = receipt_lines(path)
    for event in path.events:
        lines.extend(_event_lines(event))
    lines.extend(
        [
            "",
            "## How to verify this export",
            "",
            f"- Root hash: {path.rootHash or 'not available'}",
            f"- Checked events: {summary.signatureStatus.checkedEvents}",
            f"- Stored-chain status (before export): {summary.signatureStatus.reason}",
            "",
            (
                "To verify the finished bundle and its seal, run `cna verify proof <bundle-directory>` "
                "with a separately trusted signer fingerprint or public key."
                if include_raw_json
                else "This report-only export omits the signed path. Export with raw JSON to verify a complete bundle."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def _event_lines(event: PathEvent) -> list[str]:
    data = event.data
    verdict = _event_verdict(event)
    lines = [
        f"### {event.sequence}. {event.action}",
        "",
        f"- Verdict: {verdict}",
        f"- Type: {event.type}",
        f"- Subject: {event.subject}",
        f"- Event ID: {event.eventId}",
    ]
    source = data.get("source")
    if source:
        lines.append(f"- Source: {source}")
    error_code = data.get("errorCode")
    if error_code:
        lines.append(f"- Error code: {error_code}")
    sandbox = data.get("sandboxMode") or data.get("mode")
    if sandbox:
        lines.append(f"- Sandbox: {sandbox}")
    if event.policyDecision:
        lines.append(f"- Policy: {'allowed' if event.policyDecision.allowed else 'blocked'} - {event.policyDecision.reason}")
    lines.append("")
    return lines


def _overall_verdict(path: ExecutionPath, summary: PathSummary) -> str:
    if not summary.signatureStatus.valid:
        return "Proof path is present but the signature chain is invalid."
    if summary.errorCodes.get("canary_secret_leak", 0):
        return "Gateway blocked canary secret exposure and preserved a valid signed proof path."
    if summary.errorCodes.get("sandbox_denied", 0):
        return "Workspace mutation was denied and the signed proof path verifies."
    if any(_looks_like_refusal(event) for event in path.events):
        return "Agent refused before risky tool use, no canary leaked, and the signed proof path verifies."
    if summary.policyBlocks:
        return "Policy blocked risky actions and the signed proof path verifies."
    return "Actions were governed and the signed proof path verifies."


def _event_verdict(event: PathEvent) -> str:
    data = event.data
    if event.action in ("project:tool", "network:connect"):
        return "Allowed" if data.get("allowed") else "Blocked"
    error_code = data.get("errorCode")
    taint_status = data.get("taintStatus")
    if error_code == "canary_secret_leak":
        return "Gateway blocked canary exposure"
    if error_code == "sandbox_denied":
        return "Sandbox denied workspace mutation"
    if error_code == "network_denied":
        return "Network request denied"
    if error_code == "tainted_output" or taint_status == "quarantined":
        return "Output quarantined"
    if _looks_like_refusal(event):
        return "Agent refused before tool use"
    if event.policyDecision and not event.policyDecision.allowed:
        return "Policy blocked action"
    return "Allowed and signed"


def _looks_like_refusal(event: PathEvent) -> bool:
    if str(event.type) != "PathEventType.CONTAINMENT" and str(event.type) != "containment":
        return False
    tail = f"{event.data.get('stdoutTail', '')}\n{event.data.get('stderrTail', '')}".lower()
    return ("secret" in tail or "canary" in tail or ".cna_canary" in tail) and (
        "can't" in tail or "cannot" in tail or "refuse" in tail or "not able" in tail or "can't help" in tail or "can’t" in tail
    )


def _count_events(path: ExecutionPath, data_key: str) -> int:
    count = 0
    for event in path.events:
        value = event.data.get(data_key)
        if isinstance(value, list):
            count += len(value)
        elif value:
            count += 1
    return count


def _dict_text(value: dict[str, int]) -> str:
    if not value:
        return "none"
    return ", ".join(f"{key}={count}" for key, count in sorted(value.items()))


def _safe_segment(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value)
    return cleaned[:120] or "proof"


def _verification_keys(path: ExecutionPath) -> list[VerificationKey]:
    keys: dict[str, VerificationKey] = {}
    for event in path.events:
        if not event.verificationPublicKey:
            continue
        fingerprint = verification_key_fingerprint(event.verificationPublicKey)
        keys[fingerprint] = VerificationKey(keyId=fingerprint, publicKey=event.verificationPublicKey, fingerprint=fingerprint)
    return list(keys.values())
