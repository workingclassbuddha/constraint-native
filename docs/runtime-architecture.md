# Runtime Architecture

## Public Interfaces

The Python runtime and TypeScript console share these JSON shapes:

- `ConstraintSnapshot`: `lambda`, `gamma`, `theta`, `mirror`, `mirrorVariance`, `breathingState`, `scar`, `recoveryLatency`, `autocorrelation`, `warnings`.
- `AgentRun`: `runId`, `task`, `cwd`, `status`, `budget`, `startedAt`, `completedAt`, `objective`, `currentStep`, `artifacts`, `providerConfig`, `workspaceRef`.
- `ProviderConfig`: provider, model, temperature, max tokens, live/mock mode.
- `WorkspaceRef`: source cwd, isolated worktree path, branch, base commit, dirty-state note.
- `ActionProposal`: `kind`, `intent`, `target`, `params`, `expectedGain`, `expectedCost`, `riskTags`, `requiresApproval`.
- `ViabilityDecision`: `decision`, `reason`, `constraintsBefore`, `projectedConstraints`, `recoveryAction`.
- `PatchSet`: files changed, insertion/deletion counts, validation status, approval requirement.
- `ApprovalRequest`: reason, risk tags, proposed action, timeout behavior, status.
- `RunEvent`: typed SSE event for provider deltas, proposals, gates, tools, diffs, approvals, recovery, completion, errors, and cancellation.
- `TraceEvent`: `proposal`, `decision`, `observation`, `constraints`, `citations`, `changedFiles`, `text`.

## Viability Logic

- `BREATHING`: constraints remain in band and the loop is making progress with healthy tool feedback.
- `FROZEN`: repeated low-information actions, repeated planning, or stable but unproductive state.
- `CHAOTIC`: high mirror variance, repeated tool failures, plan thrash, rising autocorrelation, or recovery latency spikes.
- `COLLAPSED`: hard safety violation, exhausted budget, unrecoverable failure, scar over threshold, or a core constraint below minimum.

Gate policy:

- Low `Λ` redirects into `orient`.
- Low `Γ` redirects into `bind`.
- Low `Θ` redirects high-cost work into `rest`.
- Rising scar or low mirror redirects into `withdraw` or `ask_human`.
- `patch` and `test` only proceed when projected constraints remain viable.
- Destructive shell commands, path escapes, secret-like diffs, broad diffs, and malformed provider proposals block or request approval before execution.

## Provider Model

The default provider is deterministic and test-only. OpenAI and Anthropic providers are proposal adapters only: they stream model output, return one structured `ActionProposal`, and do not own the loop. The runtime owns gates, tools, recovery, persistence, and trace emission.

OpenAI live runs require `OPENAI_API_KEY` and `CNA_OPENAI_MODEL`. Anthropic live runs require `ANTHROPIC_API_KEY` and `CNA_ANTHROPIC_MODEL`. Missing configuration fails the run with an explicit event.

## State And Workspaces

Runs are persisted in local SQLite tables for runs, events, provider calls, and approvals. `POST /runs` starts a run, `/events` streams typed SSE events, `/cancel` marks the run canceled, and `/resume` continues from stored trace state.

Autonomous writes default to an isolated workspace:

- Git repositories use `.cna/worktrees/{runId}` on branch `codex/cna-run-{runId}` from the base commit.
- Non-git directories use an isolated copy under `.cna/worktrees/{runId}`.
- Dirty source checkouts are recorded in `WorkspaceRef.dirtyStateNote`; the isolated run starts from committed state rather than mutating the active checkout.

## Governed Agent OS And Safety Kernel

The runtime stores a signed execution path beside the existing run trace. Every emitted run event is mirrored as a `PathEvent` with a previous-signature link. New records are signed with local Ed25519 keys and include a payload hash, signer fingerprint, and publicly verifiable signature. Older HMAC records remain readable and are marked as `legacy_hmac`. `GET /runs/{runId}/path` returns the replayable path, and `GET /runs/{runId}/otel` maps that path into an OpenTelemetry-style `resourceSpans` payload.

Local governance state is persisted in SQLite:

- `schema_metadata` for compatible local migrations and legacy proof-gap counters.
- `path_events` for signed proposal, policy, tool, diff, approval, and completion events.
- `plugins` for signed plugin manifests, checksums, declared permissions, sandbox/network/write/cost policy, risk reports, and enabled/quarantined state.
- `memory_records` for episodic, semantic, procedural, resource, and vault memories with provenance, confidence, TTL, taint, source path, and quarantine support.
- `evolution_proposals` for self-evolution artifacts and promotion decisions.
- `gauntlet_runs` for deterministic acceptance evidence and reliability/security metrics.
- `policy_bundles` and signed policy decisions for JSON policy DSL evaluation.

Proof reports export verifier-ready bundles containing `report.md`, canonical signed `path.json`, `summary.json`, `policy-bundle.json`, `verification-key.json`, and `manifest.json`. Redacted path-display JSON is written separately only when redaction is needed, so `path.json` remains signature-verifiable. New Ed25519 path events carry their public verification key and fingerprint, allowing mixed key-rotation paths to verify without the current private key.

Policy evaluation is local, default-deny and deny-wins (a matching deny always beats a matching allow; paths are normalised and relative escapes denied). Live gateway calls must pass the capability grant, the MCP tool policy **and** the active bundle's explicit deny rules (a matching bundle deny blocks the call, before an upstream server runs, and is recorded with its bundle and rule). The bundle's default decision isn't applied live, and a bundle allow can't override another engine's deny. Plugin calls don't consult bundles yet. Signed JSON policy bundles can allow or deny by subject, action, path scope, network host scope, risk tags, approval requirements, and budget limits. Each decision records the bundle id, rule id, reason, input hash, and signature. The preset policy studio generates signed bundles for read-only repo, docs-write-only, tests-only, deny-network, no-memory-persistence, and MCP-readonly onboarding.

Agent setup preparation writes generated managed profiles under `.cna/managed-profiles/{agentId}` and records an `agent.prepare` path event. It never mutates user-owned Hermes, Claude, Codex, or OpenClaw config paths; full containment is reported only when Constraint Native owns the launch boundary.

Self-evolution follows `discover -> propose -> quarantine -> mutate -> gauntlet -> sign -> activate -> monitor -> rollback`. The first implementation enforces the activation rule at promotion time: no proposal can become active unless its artifact checksum/signature, trace path, diff, policy report, passed gauntlet result, and rollback metadata are persisted.

Plugin and MCP execution are brokered. Unsigned or unverifiable manifests can be stored only in quarantine, broad write policies and root-trust permissions are denied, declared tools and argument schemas are checked, path escapes are blocked, budgets/timeouts are enforced, and MCP-style tool output plus stderr are scanned for indirect prompt-injection markers and secret-shaped material before data can be returned as clean. Bundled beta-safe plugins use the `strict-native-json` protocol and the compiled `ConstraintNativeStrictRunner`; Python `native-json` and `mcp-stdio` adapters are compatibility mode and require an approved `plugin.compatibility.run` approval. Native MCP read/search/proof/output-scan tools are allowed only through capability path policy; native write/network and upstream MCP tools require explicit approved tool policy.

Plugin installation now uses a real local-folder lifecycle. `POST /plugins/install` accepts a source directory, reads `plugin.json`, validates the entrypoint, rejects symlink/path escapes and unsafe runtimes, copies it to `.cna/plugins/{pluginId}/{version}`, computes an installed-tree artifact checksum, signs the manifest with the local trust root, and returns an install response with risk report, installed path, and top-level `accepted`. The same endpoint also accepts manifest-only evaluation payloads; those records are persisted for inspection, quarantined, and blocked from enablement when the risk report is not accepted. `POST /plugins/{pluginId}/grant` persists a signed capability grant after approval, and `POST /plugins/{pluginId}/tools/{toolName}` executes the enabled plugin through the broker. Both `native-json` and minimal `mcp-stdio` adapters emit signed path events for grants and calls.

On macOS, plugins run through generated `sandbox-exec` profiles with write access denied except for `.cna/plugin-runs/{callId}` and explicitly granted write paths. Strict native runner profiles omit broad `(allow file-read-data)` and are labeled `readContainment=strict` only when the strict runner probe passes and no compatibility grants are present. Python startup on macOS commonly needs the compatibility grant, so Python/MCP runs are labeled `readContainment=compatibility`, not strict read containment. Non-macOS or disabled-sandbox runs are marked `policy-only` in the broker result. Capability grants are checked for signature validity, subject match, expiry, path policy, and call budget before execution.

`GET /approvals`, `POST /approvals`, and `POST /approvals/{approvalId}/resolve` expose the local approval queue. Gated API operations return HTTP 202 with `approval_required`; retrying with an approved `approvalId` completes the action. For runs, approval resume executes the exact stored proposal once and never bypasses blocked shell/path/secret validation.

All runtime API routes except `/health` require `X-CNA-Token`, and every request must use a loopback `Host`. The macOS sidecar generates the token per launch (`CNA_LOCAL_API_TOKEN`) and injects it into `RuntimeAPIClient`; other launches use a 0600 token file at `<state dir>/api-token`, which the Vite dev server reads automatically. The web client streams run events with `fetch` rather than `EventSource` so SSE is protected by the same header.

Trust material is accessed through a `TrustStore` abstraction. Python uses local Ed25519 material plus legacy HMAC compatibility, macOS Keychain by default on Darwin, and a file or memory backend for tests and non-macOS environments. The native Swift app has a matching Keychain trust status reader and decodes public verification-key status.

The deterministic gauntlet covers fixture bug patching, failed-test recovery, broad diff blocking, plugin permission denial, malicious manifest rejection, MCP prompt injection, memory poisoning, tainted memory quarantine, self-evolved skill promotion, rollback metadata, approval resume, cost budget exhaustion, OpenTelemetry export shape, symlink rejection, MCP policy enforcement, and proof key shape. `npm run public-beta:check` adds web build/tests, runtime doctor, macOS tests, proof export/verify smoke, and macOS packaging. Live provider gauntlets remain opt-in.
