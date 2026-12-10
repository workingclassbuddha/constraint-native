# Phase 0 baseline — 2026-11-26

Baseline of `main` at `92253b1` (merge of PR #5), before any roadmap change.

## Environment

| Item | Value |
|---|---|
| OS | Linux 6.18 x86_64 (Claude's cloud workspace) — **not macOS** |
| Python | 3.12.3 in `.venv` (matches CI's `setup-python: 3.12`) |
| Node / npm | 22.23 / 10.9 (CI: Node 22) |
| Swift, `sandbox-exec`, Keychain | not available |
| Agent CLIs on PATH | `claude` present; `codex`, `hermes`, `openclaw` absent |
| Env for runtime checks | `CNA_SQLITE_PATH=.cna/runtime.sqlite3 CNA_TRUST_BACKEND=file CNA_TRUST_PATH=.cna/trust.key` (same as CI) |

Install: `python3.12 -m venv .venv && .venv/bin/pip install -e "services/runtime[dev]" && npm ci`.

## Results

Checks from the README "Validation" section, run one by one.

| Check | Result | Time | Notes |
|---|---|---|---|
| `npm run test` | ✅ pass | 0.9 s | Vitest: 2 files, 8 tests passed |
| `npm run build` | ✅ pass | 2.4 s | Vite production build |
| `npm run runtime:test` | ✅ pass | 15.0 s | pytest: **68 passed, 8 skipped**, 1 warning |
| `npm run runtime:doctor` | ✅ pass | 0.3 s | Reports `sandbox.available=false`, trust `ed25519` |
| `npm run runtime:gauntlet` | ✅ pass | 0.4 s | All gauntlet cases `passed` |
| `npm run runtime:proof-smoke` | ❌ fail | 2.1 s | Only the final `strict_run.ok` assert fails; see below |
| `npm run launch:check` | ⏭ not runnable | — | First step is `macos:build` (`swift build`) |
| `npm run public-beta:check` | ⏭ not runnable | — | Wraps `launch:check` + macOS-only steps |
| `npm run macos:build` / `macos:test` | ⏭ not runnable | — | Needs Swift on macOS |
| `npm run runtime:strict-probe` | ⏭ not runnable | — | Needs the Swift `ConstraintNativeStrictRunner` + `sandbox-exec` |
| `./script/build_and_run.sh --verify` | ⏭ not runnable | — | macOS app launch |

### The 8 skipped runtime tests

All are macOS-gated, so **the strongest containment claims are untested on Linux and in CI**:

- 4 × "ConstraintNativeStrictRunner has not been built" (`test_cli_product.py:18`, `test_governed_os.py:63` ×3)
- 4 × "macOS sandbox-exec is required" (`test_governed_os.py:452, 527, 807, 854`)

### Proof smoke on Linux

`scripts/proof_smoke.sh` installs the `repo-inspector` plugin and runs it through the strict runner, then runs the Hermes firewall demo, exports a proof and verifies it. On Linux:

- The strict plugin run returns `ok=false, status=blocked, typedError="ConstraintNativeStrictRunner was not found"`. It **fails closed**, which is correct behaviour.
- The demo, proof export and `verify proof` all succeed: 11 events, `valid=true`, `publicVerifiable=true`.
- The script asserts `strict_run.ok is True` on every platform, but only checks `readContainment == "strict"` on Darwin. So the script itself is macOS-only. **Gap:** it should skip the strict step off macOS, or be labelled macOS-only. **Fixed in Phase 1:** off macOS the script now asserts the strict step fails closed (`blocked`, runner not found), and it runs in Linux CI.

## macOS checks still owed

Pending a run on Matt's Mac (no Mac shell was available during this phase): `macos:build`, `macos:test`, `runtime:strict-probe`, `runtime:proof-smoke` (full), `public-beta:check`, the 8 skipped pytest cases, and `./script/build_and_run.sh --verify`.

## Audit experiments (reproductions)

Scripts are in [`experiments/`](experiments/). Run each from the repo root with `PYTHONPATH=services/runtime .venv/bin/python -I <script> …`.

### E1 — Forged proof bundle verifies (`forge_proof.py`)

I took a real exported bundle (from proof smoke), changed event 9 (`tool:network/request`, originally `status=blocked`, `allowed=false`, url `https://example.com`) to `status=allowed`, `allowed=true`, url `https://attacker.example/exfil`. I then re-signed every event with a freshly generated Ed25519 key, put that key into each event's `verificationPublicKey`, and recomputed `rootHash`.

```
$ python -m runtime.cli verify proof /tmp/audit/forged
{ "valid": true, "checkedEvents": 11, "reason": "signature chain valid",
  "signatureAlgorithm": "ed25519", "publicVerifiable": true, "tampered": false }
```

Cause: `proof.py:80` passes `public_key=None` whenever every event carries `verificationPublicKey`, so `proof.py:28` verifies each event against the key embedded in the bundle. The fingerprint check at `proof.py:29` compares the event's key with the event's own fingerprint, which is circular. Nothing ties the bundle to a key the verifier already trusts. → Phase 1 Task 1.

### E2 — Local API with no token and a foreign Host (`api_noauth_probe.py`)

With `CNA_LOCAL_API_TOKEN` unset and every request sent with `Host: attacker.example:8765` (as a DNS-rebinding page would):

```
GET  /trust/status                        -> 200
POST /trust/rotate {}                     -> 202 approval_required
POST /trust/rotate {"confirm": true}      -> 200   (signing root rotated)
with CNA_LOCAL_API_TOKEN set, no header   -> 401
```

Causes:
- `api.py:124–126` skips auth when the token is unset.
- No `Host` check exists anywhere.
- `confirm: true` makes `/trust/rotate` approve itself (`api.py:882–883`, via `approve_immediately`).

### E3 — An earlier allow shadows later denies in the default bundle (`policy_first_match.py`)

Evaluating `subject=agent:hermes, action=mcp.tool.call, targetPath=.` against the shipped default bundle:

```
riskTags=['network']          allowed=False rule=deny-network-default
riskTags=['read', 'network']  allowed=True  rule=allow-governed-read
riskTags=['write']            allowed=False rule=deny-write-default
riskTags=['read', 'write']    allowed=True  rule=allow-governed-read
```

Cause: `policy.py:63` returns the first matching rule, and the default bundle lists `allow-governed-read` before the deny rules. Adding a `read` tag turns any denied network or write request into an allow. Impact is limited today because the gateway doesn't call this engine (claims C-G2). → Phase 1 Task 5.

### Note on E2

The macOS sidecar does set a per-launch token (`RuntimeProcess.swift:56`), and the docs already call raw dev mode unprotected. The risk is limited to `npm run runtime:dev` and any other launch without the token. → Phase 1 item 7. Also noted for Phase 1: the same self-approving `confirm` flag appears on at least seven API routes. Four call `approve_immediately` directly (`api.py:300` agent run, `492` MCP tool policy, `777` memory write, `883` trust rotate) or through `_confirmed_id` (`api.py:151`, used at `703` plugin enable, `726` plugin grant, `825` evolution promote). So approvals stop accidents in the UI, but they are **not a boundary against anything that can call the API**. The API token is the only boundary.
