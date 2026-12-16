"""Run two hypothetical requests through real policy evaluation and verify their signed receipt."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEMO_ID = "first-proof"
# This child sees only disposable state and the sample input. It does not call a
# tool or execute either request. Use the same policy and proof code as the CLI.
RECORD = """
import json
from runtime.policy import evaluate_policy_request
from runtime.schemas import PathEvent, PolicyEvaluationRequest
from runtime.storage import RunStore

store = RunStore()
for sequence, (action, risk_tag, expected) in enumerate(
    [('workspace.read', 'read', True), ('workspace.write', 'write', False)], 1
):
    request = PolicyEvaluationRequest(
        subject='agent:fixture', action=action, targetPath='README.md', riskTags=[risk_tag]
    )
    decision = evaluate_policy_request(store, request)
    if decision.allowed is not expected or not decision.policyRuleId:
        raise SystemExit(f'Unexpected sample policy response: {decision.reason}')
    store.append_path_event(PathEvent(
        runId='first-proof', sequence=sequence, type='policy_decision',
        subject=request.subject, action=action, policyDecision=decision,
        data={'fixture': True, 'executed': False},
    ))
    print(json.dumps({'action': action, 'allowed': decision.allowed, 'rule': decision.policyRuleId,
                      'reason': decision.reason}))
"""


def demo(out: Path | None) -> Path:
    with tempfile.TemporaryDirectory(prefix="cna-proof-state-") as work_dir:
        work = Path(work_dir).resolve()

        def isolated(root: Path) -> dict[str, str]:
            return {
                "PATH": os.defpath,
                "HOME": str(root),
                "TMPDIR": str(work),
                "PYTHONPATH": str(PACKAGE_ROOT),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "CNA_STATE_DIR": str(root / "state"),
                "CNA_SQLITE_PATH": str(root / "state" / "demo.sqlite3"),
                "CNA_TRUST_BACKEND": "file",
                "CNA_TRUST_PATH": str(root / "trust" / "demo.key"),
                "CNA_WORKSPACE_ROOT": str(work),
            }

        def run(*args: str, home: Path) -> str:
            proc = subprocess.run([sys.executable, *args], cwd=home, env=isolated(home),
                                  capture_output=True, check=False, text=True, timeout=30)
            if proc.returncode:
                raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"CLI exited {proc.returncode}")
            return proc.stdout

        if out is None:
            out = Path(tempfile.mkdtemp(prefix="cna-first-proof-")).resolve()
        else:
            out = out.expanduser().resolve()
            out.mkdir(mode=0o700)  # Refuse an existing output. Never replace a receipt.

        signer, verifier = work / "signer", work / "verifier"
        signer.mkdir()
        verifier.mkdir()
        cli = ("-m", "runtime.cli")
        decisions = [json.loads(line) for line in run("-c", RECORD, home=signer).splitlines()]
        if [item["allowed"] for item in decisions] != [True, False]:
            raise ValueError("Expected exactly two policy decisions: allow and deny.")
        pin = json.loads(run(*cli, "trust", "export-public-key", home=signer))
        (out / "public-key.json").write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
        run(*cli, "report", "proof", DEMO_ID, "--out", str(out), home=signer)
        bundle = out / DEMO_ID
        result = json.loads(run(*cli, "verify", "proof", str(bundle),
                                "--fingerprint", pin["fingerprint"], home=verifier))
        if not (result["valid"] and result["complete"] and result["keyPinned"] and result["publicVerifiable"]
                and result["checkedEvents"] == 2
                and "report.md" in result["verifiedFiles"]
                and set(result["verifiedFiles"]) == {file.name for file in bundle.iterdir()}):
            raise ValueError(f"Did not verify the full receipt against the demo key: {result['reason']}")
        for row in decisions:
            print(f"{'ALLOW' if row['allowed'] else 'DENY ':5}  {row['action']:15}  {row['rule']}")
        print("Two signed trial decisions verified. Neither request was executed.")
        print(f"Pinned key: {pin['fingerprint']}")
        print(f"Verified files: {', '.join(sorted(result['verifiedFiles']))}")
        print(f"Open: {bundle / 'report.md'}")
        command = ["env", f"PYTHONPATH={PACKAGE_ROOT}", sys.executable, "-m", "runtime.cli", "verify", "proof", str(bundle),
                   "--fingerprint", pin["fingerprint"]]
        print(f"Verify again against this pinned signer:\n  {shlex.join(command)}")
        return out
