# Product Spec

## Shape

This repo is a hybrid workspace:

- `apps/web`: Vite + React public site and `/agent` console.
- `services/runtime`: FastAPI + Pydantic runtime that owns the agent loop, SQLite state, provider adapters, and isolated workspaces.
- `docs`: research map, architecture notes, and product specs.

The existing `/`, `/manifesto`, and `/sandbox` routes remain public-facing. `/sandbox` is explicitly the toy explanation. `/agent` remains a web/reference surface.

The public-launch product surface is the native macOS app, **Constraint Native** (`app.constraintnative.agentos`). SwiftUI is the launch-critical operator UI: Cockpit, Agents, MCP Gateway, Paths, Plugins, Memory, Gauntlet, Trust, Research, Settings, and the first-run proof wizard.

## Agent Loop

Every runtime step follows the same contract:

1. Intake task and current trace state.
2. Propose one `ActionProposal`.
3. Project constraints and produce a `ViabilityDecision`.
4. Execute the selected tool only if the gate allows it.
5. Record `ToolResult`.
6. Update post-step `ConstraintSnapshot`.
7. Continue, recover, ask for human input, block, or finish.

The runtime never executes a tool without a proposal, viability decision, tool result, and post-step constraint snapshot in the trace.

## Action Families

- `orient`: regain evidence/world-model coherence.
- `bind`: reconnect the plan to concrete files, tests, or objective state.
- `rest`: preserve budget/context/tool reserve.
- `withdraw`: reduce blast radius after low mirror, rising scar, or failure.
- `explore`: gather wider information when viability allows.
- `forage`: look for local opportunities such as TODOs, failing tests, or relevant symbols.
- `patch`: apply a bounded source change.
- `test`: run allowlisted verification commands.
- `git_status`: inspect branch state.
- `git_diff`: inspect current branch diff.
- `finish`: write the completion artifact and stop.
- `ask_human`: stop for approval or missing context.

## Tool Boundaries

Implemented tool families:

- Repository search/read.
- Env-gated source fetch.
- Unified diff patch application, with find/replace converted into a checked diff.
- Allowlisted shell checks and test/build execution.
- Git status/diff inspection.
- Artifact writing under `.cna/artifacts/{runId}` inside the isolated workspace.
- Approval, cancel, and resume requests.

Shell commands are parsed without `shell=True`, checked against an allowlist, and blocked on destructive or shell-control tokens.
Patches are checked for path escape, broad diff size, secret-like added content, and `git apply --check` before application.

## Providers

The mock provider remains deterministic for tests and demos. OpenAI and Anthropic adapters are first-class proposal providers: they stream model output, parse one structured action proposal, and never execute tools themselves. OpenAI uses the Responses API function/tool shape; Anthropic uses Messages streaming tool-use and defers partial JSON execution until a full tool input parses.

Live provider model names come from configuration (`CNA_OPENAI_MODEL` or `CNA_ANTHROPIC_MODEL`, or an explicit runtime config). Missing keys or model names fail the run clearly.

## Runtime API

- `POST /runs`
- `GET /runs/{runId}`
- `GET /runs/{runId}/events`
- `POST /runs/{runId}/cancel`
- `POST /runs/{runId}/resume`
- `GET /runs/{runId}/diff`
- `POST /runs/{runId}/approvals/{approvalId}`
- `POST /runs/mock`
- `POST /plugins/install` with either a local plugin source path or a manifest-only evaluation payload. The response includes top-level `accepted` mirroring `riskReport.accepted`; unsafe manifests are persisted in quarantine and cannot be enabled.
- `POST /plugins/{pluginId}/grant`
- `POST /plugins/{pluginId}/tools/{toolName}`
- `GET /trust/status`
- `POST /trust/rotate`
- `POST /trust/verify-path`
- `GET /trust/public-key`
- `POST /trust/verify-proof`
- `GET /setup/status`
- `POST /reports/proof`
- `GET /policy/bundles`
- `POST /policy/bundles/install`
- `POST /policy/evaluate`
- `GET /policy/presets`
- `POST /policy/presets/{presetId}/install`
- `POST /agents/{agentId}/prepare`

## Agent Firewall And Safety Kernel

Constraint Native's current flagship flow is a real local agent launched behind a managed gateway. Hermes is the primary live demo, with Claude Code, Codex CLI, and OpenClaw represented by the same adapter model.

Full containment means Constraint Native owns the launch boundary: managed home/config, scrubbed environment, governed workspace, gateway-only tools, sandbox/policy enforcement, and signed proof path. Already-running external apps can be observed or mediated, but they are not called fully contained until a launch command is configured and verified.

The Safety Kernel layer adds:

- Ed25519 path-event signing with public verification-key export.
- Legacy HMAC compatibility for older path records.
- Offline proof bundles for Markdown + JSON replay.
- Signed JSON policy bundles with default-deny, deny-wins evaluation; their explicit deny rules also gate live gateway calls.
- Preset policy studio for read-only repo, docs-write-only, tests-only, deny-network, no-memory-persistence, and MCP-readonly onboarding.
- Centralized secret/canary scanning for MCP output, agent output, memory writes, reports, and path export.
- MCP gateway enforcement for declared tools, schemas, path normalization, budgets, timeouts, taint, and upstream manifest digests.

## Governed Plugins

The first finished platform-kernel slice is the governed plugin lifecycle. A plugin installs from a local folder containing `plugin.json` and an entrypoint. Install validates the manifest, rejects symlinks/path escapes and unsafe runtimes, copies the folder into `.cna/plugins/{pluginId}/{version}`, computes an artifact checksum, signs the manifest with the local trust root, persists a risk report, and keeps the plugin quarantined until explicitly enabled.

Three broker adapters are supported:

- `strict-native-json`: bundled beta-safe operations execute through the compiled `ConstraintNativeStrictRunner` with fixed tool dispatch, no shell, no dynamic plugin loading, and no network APIs.
- `native-json`: one subprocess receives a JSON request on stdin and returns a JSON result on stdout.
- `mcp-stdio`: a minimal line-delimited MCP-compatible JSON-RPC subset for `initialize`, `tools/list`, and `tools/call`.

The bundled `plugins/repo-inspector` plugin reads allowlisted repo files, emits structured facts, and can persist clean facts as audited semantic memory only when the broker call requests it, a `memory.write` grant exists, and the memory write approval is resolved. Plugin path events redact secret-shaped arguments before signing.

Enablement, grants, memory persistence, compatibility plugin execution, trust rotation, and promotions use the shared approval queue. API callers receive HTTP 202 with an `approval_required` payload, while `cna --confirm` flows create and resolve the same approval record in one command. Run approval resume executes the exact approved proposal once. On macOS, plugin calls run through generated `sandbox-exec` profiles and return a `SandboxReport`.

## Native macOS Product

The SwiftUI app uses a native sidebar-detail layout for Cockpit, Agents, MCP Gateway, Paths, Runs, Plugins, Memory, Evolution, Gauntlet, Trust, Research, and Settings. In development it launches the Python runtime sidecar with `python3 -m uvicorn runtime.api:app` on loopback and sets a per-launch `CNA_LOCAL_API_TOKEN` that the client sends as `X-CNA-Token`. Setup and agent surfaces show whether the local API is protected, whether the strict native runner is usable, whether compatibility execution remains available, which compatibility grants were needed, and whether proof exports have canonical `path.json` plus optional redacted display JSON. Production packaging stages a `.app` bundle, signs it ad hoc by default or with `CNA_DEVELOPER_ID_APPLICATION`, and provides a notarization script that submits only when `CNA_NOTARY_PROFILE` is present.

On first launch the app shows a dark premium setup flow: agent detection, workspace selection, policy preset preview/install, managed profile preparation, live Hermes confirmation, proof replay, proof export, and offline verification. Live Hermes requires explicit user confirmation and the runtime `CNA_ENABLE_LIVE_HERMES=1` gate. Setup status distinguishes protected sidecar mode from raw unprotected dev mode.

## Offline Acceptance

The runtime must run without network or live model keys. The deterministic mock planner can patch the fixture repo in an isolated workspace, recover from one induced verification failure, rerun tests, and finish with an artifact and trace.
