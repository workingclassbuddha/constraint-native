# CI gap list — Phase 0 audit

Input for roadmap Phase 3.6. Baseline: `.github/workflows/launch-checks.yml` at `92253b1`.

## What CI runs today

One job, `deterministic`, on `ubuntu-latest`, triggered by every PR and every push to `main`:

`npm ci` → `pip install -e services/runtime[dev]` → `npm run test` → `npm run build` (includes `tsc --noEmit`) → `npm run runtime:test` → `npm run runtime:doctor` → `npm run runtime:gauntlet`

Env: `CNA_TRUST_BACKEND=file`, `CNA_TRUST_PATH=.cna/trust.key`, Python 3.12, Node 22.

## Gaps

| # | Gap | Impact | Evidence | Phase |
|---|---|---|---|---|
| G1 | **No macOS job.** No `swift build`, no `swift test`. | The launch-critical app and the strict runner are never built or tested in CI | Workflow has a single `ubuntu-latest` job | 3.6 |
| G2 | **The strongest containment tests never run in CI.** 8 pytest cases skip off macOS (strict runner ×4, `sandbox-exec` ×4). | Every `strict` claim (C-L4, C-L5, C-W6) is unverified by automation | Baseline: 68 passed, 8 skipped; skip reasons in `baseline.md` | 3.6 |
| G3 | **No strict-runner probe** (`runtime:strict-probe`) | Strict read containment can regress silently | Not in the workflow | 3.6 |
| G4 | ~~**No proof smoke**~~ **Fixed in Phase 1:** portable, runs in Linux CI (`runtime:proof-smoke`) | Export/verify path untested end to end in CI; the script is also macOS-only as written (asserts `strict_run.ok`) | `baseline.md` § Proof smoke | 1 (make it portable), 3.6 |
| G5 | **`launch:check` can't run on Linux**: it starts with `macos:build` | The "standard checks" in the roadmap and README aren't reproducible on Linux or in the current CI | `package.json` `launch:check` | 3.6 (split into a portable `check` plus a `check:macos`) |
| G6 | **No forged-proof / red-team tests.** Tamper-without-re-sign is tested; re-sign-with-other-key isn't. | E1 would pass CI | `test_cli_product.py:224`; no test for E1 | 1 (Task 1 test), 3.1 |
| G7 | **No Python lint/format/type checks** (`ruff`, `mypy`) | Style drift; no strict typing on trust/proof/policy code | No config in `pyproject.toml` | 3.3 |
| G8 | **No ESLint** for the web app (type-checking *does* run via `tsc --noEmit` in `build`) | Roadmap item 3.3 is half-satisfied already | `apps/web/package.json` `build` | 3.3 |
| G9 | **No SwiftLint** | — | — | 3.3 (if practical) |
| G10 | **No coverage measurement** | Can't track the ≥90% target for security modules | No `pytest-cov` | 3.5 |
| G11 | **No property/fuzz tests** | Path safety, policy matching, scanner and verifier edge cases rely on hand-written examples | No `hypothesis` | 3.4 |
| G12 | **Actions pinned by tag, not SHA** (`actions/checkout@v4`, `setup-node@v4`, `setup-python@v5`) | Supply-chain risk | Workflow lines 18–25 | 3.6 |
| G13 | **No dependency audit** (`pip-audit`, `npm audit`) | Vulnerable deps unnoticed | — | 3.6 |
| G14 | **No `permissions:` block**, so the workflow gets the repo's default `GITHUB_TOKEN` scope | Least privilege not enforced | Workflow has no `permissions` key | 3.6 (add `permissions: contents: read`) |
| G15 | **No Python version matrix**: CI uses 3.12, `pyproject.toml` allows `>=3.11`, local dev may use 3.13 | Version-specific breakage unnoticed | `requires-python = ">=3.11"` | 3.6 (3.11 + 3.13 matrix, cheap) |
| G16 | **Trust key lives in the repo tree in CI and every `npm run` script** (`.cna/trust.key`) | Normalises the insecure layout that Phase 1 Task 2a removes; scripts must change with it | `package.json` scripts, workflow env | 1 (Task 2a) |

## Proposed target shape (for Phase 3.6, not implemented)

- `linux` job: install → ruff → mypy (strict on core) → pytest with coverage (+ hypothesis) → web lint/test/build → doctor → gauntlet → portable proof smoke → red-team (policy-only expectations) → `pip-audit` / `npm audit --omit=dev` (report only).
- `macos` job (`macos-latest`): swift build/test → strict-runner probe → full proof smoke → red-team with sandbox expectations → the 8 currently skipped pytest cases must **run**, enforced by a check that the skip count on macOS is 0.
- All actions pinned by SHA; `permissions: contents: read`.
