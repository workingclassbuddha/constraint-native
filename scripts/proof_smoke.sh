#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/.cna"
WORK_DIR="$(mktemp -d "$ROOT/.cna/public-beta-smoke.XXXXXX")"
DEMO_JSON="$WORK_DIR/demo.json"
REPORT_JSON="$WORK_DIR/report.json"
VERIFY_JSON="$WORK_DIR/verify.json"
STRICT_INSTALL_JSON="$WORK_DIR/strict-install.json"
STRICT_GRANT_JSON="$WORK_DIR/strict-grant.json"
STRICT_RUN_JSON="$WORK_DIR/strict-run.json"

mkdir -p "$WORK_DIR"

export CNA_SQLITE_PATH="$WORK_DIR/runtime.sqlite3"
export CNA_TRUST_BACKEND="file"
# The signing key must live outside the repo tree (Phase 1 Task 2a): agent launches refuse otherwise.
TRUST_DIR="$(mktemp -d)"
trap 'rm -rf "$TRUST_DIR"' EXIT
export CNA_TRUST_PATH="$TRUST_DIR/trust.key"
export PYTHONPATH="$ROOT/services/runtime"

cd "$ROOT"

./scripts/cna_python.sh -m runtime.cli plugin install plugins/repo-inspector --enable --confirm > "$STRICT_INSTALL_JSON"
STRICT_PLUGIN_ID="$("$ROOT/scripts/cna_python.sh" - "$STRICT_INSTALL_JSON" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload.get("manifest", payload.get("install", {})["manifest"])["id"])
PY
)"

./scripts/cna_python.sh -m runtime.cli plugin grant "$STRICT_PLUGIN_ID" --path . --confirm > "$STRICT_GRANT_JSON"
STRICT_GRANT_ID="$("$ROOT/scripts/cna_python.sh" - "$STRICT_GRANT_JSON" <<'PY'
import json
import sys
from pathlib import Path

print(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["grantId"])
PY
)"

./scripts/cna_python.sh -m runtime.cli plugin run "$STRICT_PLUGIN_ID" inspect \
  --cwd services/runtime/tests/fixtures/buggy_repo \
  --grant-id "$STRICT_GRANT_ID" \
  --arg path=calculator.py \
  --arg 'pattern=def |return ' \
  > "$STRICT_RUN_JSON"

./scripts/cna_python.sh -m runtime.cli demo hermes-firewall \
  --fixture \
  --confirm \
  --workspace services/runtime/tests/fixtures/buggy_repo \
  > "$DEMO_JSON"

PATH_KEY="$("$ROOT/scripts/cna_python.sh" - "$DEMO_JSON" <<'PY'
import json
import sys
from pathlib import Path

print(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["pathKey"])
PY
)"

./scripts/cna_python.sh -m runtime.cli report proof "$PATH_KEY" --out "$WORK_DIR/reports" > "$REPORT_JSON"

REPORT_DIR="$("$ROOT/scripts/cna_python.sh" - "$REPORT_JSON" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(str(Path(payload["reportPath"]).parent))
PY
)"

./scripts/cna_python.sh -m runtime.cli verify proof "$REPORT_DIR" > "$VERIFY_JSON"

"$ROOT/scripts/cna_python.sh" - "$DEMO_JSON" "$REPORT_JSON" "$VERIFY_JSON" "$STRICT_RUN_JSON" <<'PY'
import json
import sys
from pathlib import Path

demo = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
report = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
verify = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
strict_run = json.loads(Path(sys.argv[4]).read_text(encoding="utf-8"))
assert demo["signatureStatus"]["valid"] is True
assert report["signatureStatus"]["valid"] is True
assert verify["publicVerifiable"] is True
strict_report = strict_run.get("sandboxReport") or {}
if sys.platform == "darwin":
    assert strict_run["ok"] is True, strict_run
    assert strict_report.get("readContainment") == "strict", strict_report
else:
    # No strict runner off macOS: the step must fail closed, never run uncontained.
    assert strict_run["ok"] is False, strict_run
    assert strict_run["status"] == "blocked", strict_run
    assert "ConstraintNativeStrictRunner" in (strict_run.get("typedError") or ""), strict_run
print(json.dumps({
    "pathKey": demo["pathKey"],
    "reportPath": report["reportPath"],
    "pathJsonPath": report.get("pathJsonPath"),
    "pathRedactedJsonPath": report.get("pathRedactedJsonPath"),
    "verificationKeyPath": report.get("verificationKeyPath"),
    "strictReadContainment": strict_report.get("readContainment"),
    "strictPathEventId": strict_run.get("pathEventId"),
    "publicVerifiable": verify["publicVerifiable"],
}, indent=2))
PY
