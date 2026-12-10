# Code map — Phase 0 audit

`main` at `92253b1`. Line counts from `wc -l`. Responsibilities are summarised from reading the modules, not from docstrings.

## Totals

| Surface | Files | Lines | Tests |
|---|---|---|---|
| Python runtime (`services/runtime/runtime`) | 29 | 13,464 | 9 test files, 2,642 lines (68 pass + 8 macOS-only skips) |
| macOS app + strict runner (`apps/macos/ConstraintNative`) | 30 Swift | 7,469 | `RuntimeModelTests.swift` (971 lines) and others; not run this phase |
| Web reference console (`apps/web/src`) | — | 2,787 TS/TSX | 2 Vitest files, 8 tests |
| CLI wrapper `bin/constraint-native` | 1 | 167 | — |
| Plugins | 2 (`attack-demo`, `repo-inspector`) | — | via runtime tests |

## Python runtime modules

Grouped by layer. ⚠ marks a security-critical module (Phase 3.3 strict typing and Phase 3.5 ≥90% coverage targets).

### Trust and proof core ⚠

| Module | Lines | Responsibility | Notes |
|---|---|---|---|
| `signing.py` | 143 | Ed25519/HMAC sign and verify, stable JSON, fingerprints. Reads keys from env first. | Env-var key sources (`CNA_GOVERNANCE_SIGNING_KEY`, `CNA_ED25519_SIGNING_KEY`) make the key easy to leak into child processes. |
| `trust.py` | 228 | `TrustStore`: env / keychain / file / memory backends, rotation | Backend chosen by env, then platform. |
| `proof.py` | 100 | Verify execution paths and exported bundles | **Self-supplied key bug** (E1). Small enough to rewrite test-first in Phase 1. |
| `reports.py` | 243 | Export proof bundles (`report.md`, `path.json`, …) | Canonical `path.json` written unredacted. |
| `approvals.py` | 53 | Approval queue helpers incl. `approve_immediately` | Used for API self-approval. |

### Policy and governance ⚠

| Module | Lines | Responsibility | Notes |
|---|---|---|---|
| `policy.py` | 132 | Signed JSON policy bundles, first-match evaluation | Only called from `/policy/evaluate` and `cna policy evaluate`. |
| `policy_presets.py` | 215 | Preset bundle generation | Presets don't affect gateway enforcement. |
| `governance.py` | 603 | Capability grants, `evaluate_path_policy`, plugin manifest risk, prompt-injection patterns, promotion rules | **The de facto policy engine** for gateway and plugins, separate from `policy.py`. |
| `path_safety.py` | 119 | Symlink-safe copy, symlink rejection | Well tested. |
| `secrets.py` | 81 | Secret/canary scanner and redaction | 4 regex patterns. |

### Agent firewall and gateway

| Module | Lines | Responsibility | Notes |
|---|---|---|---|
| `agents.py` | **2,341** | Agent registry, preflight, managed profiles, capsule prep, managed homes for Hermes/Claude/Codex, interactive PTY and attached sessions, one-shot runs, fixture agents (embedded Python scripts as strings, `:1876–2003`), blast radius, config generators | **Hotspot #1.** Mixes 5 adapters, session lifecycle, config generation and fixture code. Env construction is duplicated across 5 launch paths (`:1153`, `:1374`, `:1520`, `:1657`, `:1805`), which is exactly why the key leaks into every one. | **Split in Phase 3 Task 2** into the `agents/` package (below).
| `mcp_gateway.py` | 945 | MCP server/upstream registry, stdio gateway, tool policy, native tools, upstream proxying, taint/secret scan, budget | Re-lists upstream tools on every call; digest recorded only. |
| `sandbox.py` | 316 | `sandbox-exec` profile generation, sandbox probe, reports | macOS only in effect. |
| `strict_runner.py` | 189 | Locate and invoke Swift `ConstraintNativeStrictRunner` | Fails closed when the binary is missing. |
| `plugins.py` | 790 | Plugin install, enable, grant, broker (`strict-native-json`, `native-json`, `mcp-stdio`) | |
| `workspace.py` | 117 | Isolated worktrees/copies for the runtime's own agent loop | |

### Interfaces

| Module | Lines | Responsibility | Notes |
|---|---|---|---|
| `api.py` | 927 | FastAPI app: 77 routes across runs, agents, MCP, plugins, memory, evolution, trust, policy, setup; token middleware | **Hotspot #2.** One file, fail-open auth middleware (`:122`), `confirm` self-approval on 7+ routes. | **Split in Phase 3 Task 2** into `api/` (12 routers, identical URLs).
| `cli.py` | 918 | `cna` CLI: every command group plus `mcp stdio-gateway` | **Hotspot #3.** | **Split in Phase 3 Task 2** into `cli/` (one module per command group).
| `schemas.py` | 1,175 | Pydantic models shared with web/Swift (contract-tested by `test_contracts.py`) | Large but cohesive. |
| `storage.py` | 1,059 | SQLite `RunStore`: runs, events, path events, plugins, memory, policy, MCP, grants, approvals, schema migration | Signs path events on append. |
| `setup_status.py` | 196 | First-run/setup status | |

### Runtime's own agent loop and research

| Module | Lines | Responsibility | Notes |
|---|---|---|---|
| `agent.py` | 607 | Gated agent loop (propose → viability → tool → snapshot) | |
| `providers.py` | 534 | Mock / OpenAI / Anthropic proposal adapters | |
| `tools.py` | 393 | Allowlisted shell, patch apply/validate, repo search, env-gated fetch | |
| `constraints.py` | 440 | Λ/Γ/Θ/scar viability engine, early-warning metrics | Tested (`test_constraints.py`, `test_gating.py`). |
| `manifold.py` | 202 | Ψ/Ω manifold enrichment (experimental) | No tests. |
| `collective.py` | 144 | Cross-session failure scar in `~/.cna/collective.json` (experimental) | Writes outside repo state. No tests. |
| `showcases.py`, `demos.py` | 174, 74 | Firewall showcase and Hermes demo | |

## macOS app (Swift)

| Area | Main files | Notes |
|---|---|---|
| App state | `Stores/AppStore.swift` (1,062) | Hotspot for the Swift side. |
| Views | `CockpitView` (773), `AgentsView` (563), `FirstRunWizardView` (548), `PathsView` (456), `PluginsView` (235), `SharedViews` (390) | 12 sidebar sections (Phase 4.8). |
| Runtime bridge | `RuntimeAPIClient.swift` (325), `RuntimeProcess.swift` (136) | Sidecar generates the per-launch API token (`RuntimeProcess.swift:56`). |
| Models | `RuntimeModels.swift` (646) + 5 smaller | Must mirror `schemas.py` (`test_contracts.py`). |
| Strict runner | `ConstraintNativeStrictRunner/main.swift` (321) | Separate executable target; security-critical (Phase 3). |

## Web console

`pages/AgentPage.tsx` (674) is the main console; `agent/runtimeTypes.ts` (482) mirrors Python models; `agent/runtimeClient.ts` (283) handles token and SSE-over-fetch. `sim/` is the public toy simulation.

## Hotspots (ranked for Phase 3.2)

1. **`agents.py`**: split into `agents/adapters/{claude,codex,hermes,openclaw,process}.py`, `agents/sessions.py`, `agents/config_gen.py`, `agents/fixtures.py`. A single `build_env()` would fix the key-leak class in one place, so it's worth doing the env part during Phase 1 Task 2a even before the full split.
2. **Two policy engines**: `governance.evaluate_path_policy` (enforced) vs `policy.evaluate_policy_request` (advertised). Unify in Phase 1 Task 5 / Phase 2.5.
3. **`api.py`**: routers by area; centralise auth + Host check + approval semantics.
4. **`cli.py`**: split by command group.
5. **`AppStore.swift`**: watch during Phase 4 UI work.

## Repo hygiene notes (for Phase 5.5)

- Committed media: `docs/assets/constraint-native-demo.mp4` (3.5 MB) and `constraint-native-cover.png` (1.5 MB) are the largest tracked files. No build outputs (`dist/`, `.app`, `.zip`) are tracked; `.gitignore` covers them.
- `.cna/` is git-ignored, but the default file trust key and SQLite DB still live in it **inside the repo tree** (the reachability issue in the threat model, not a git issue).


## After the Phase 3 Task 2 split

No behaviour change: every moved function and method is identical at the syntax-tree level (checked
mechanically), the API's route table (methods, paths, handlers, response models, status codes, order) is
identical, and the full suite passed unchanged apart from one test that now scans the `runtime` package root.

| Package | Modules | Notes |
|---|---|---|
| `agents/` | `adapters` (the adapter interface), `gateway` (`AgentGateway`), `sessions`, `interactive`, `headless`, `environment`, `discovery`, `config`, `modes`, `fixtures`, `errors` | `AgentGateway` is one class built from three mixins (`SessionSetupMixin`, `InteractiveSessionsMixin`, `HeadlessRunsMixin`). Each adapter (`HermesAdapter`, `CodexAdapter`, `ClaudeCodeAdapter`, `ProcessAdapter`, `OpenClawGatewayAdapter`, `FixtureAdapter`) owns its preflight facts, live-launch flag, interactive command, home env and own credential; pinned by `tests/test_agent_adapters.py`. The headless launch paths still branch per adapter (they key on agent ID first). |
| `api/` | `__init__` (app, auth middleware, shared services) + `routes_{system,policy,paths,demos,agents,mcp,runs,approvals,plugins,memory,evolution,trust}` | Routers read shared services as `api.STORE` etc. at call time, so swapping one reaches every route. Included in the original declaration order. |
| `cli/` | `__init__` (`main`: parser and dispatch), `__main__`, `commands_{runtime,plugins,proof,policy,agents,mcp}`, `common` | `python -m runtime.cli` still works (agents' relay depends on it). |

The roadmap suggested one module per adapter under `agents/adapters/`; at about 150 lines for all six, a single
`adapters.py` reads better. It can be split if adapters grow.
