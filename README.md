# Constraint Native

> **Alpha software.** Expect breaking changes and rough edges.
> - **macOS (Apple silicon):** full support, including the agent sandbox.
> - **Linux:** runs policy-only for now (no OS-level agent sandbox).
> - **Windows:** not supported.
> - **Mac developer preview** available through [GitHub Actions](docs/protected-pilot.md). Apple notarization is pending release credentials. See [known limitations](docs/known-limitations.md).
>
> Constraint Native is an independent project, not affiliated with or endorsed by Anthropic, OpenAI, Nous Research
> or the OpenClaw project. Claude Code, Codex, Hermes and OpenClaw are named only to say which agents it works with.

![Constraint Native cover](docs/assets/constraint-native-cover.png)

**The open local firewall for AI coding agents.**

Constraint Native is a local Agent Firewall and MCP Security Gateway for Claude Code, Codex CLI, Hermes, configurable OpenClaw adapters, and MCP tools.

Agents work in a copy of your project. The gateway checks tool calls against your policy, can quarantine suspicious output and signs a log you can verify offline. On supported Macs, an OS sandbox also restricts access to your home folder and the original project.

## Mac menu bar pilot

**What happens if an agent tries to delete your project?** [Watch the 30-second demo](docs/assets/videos/deletion-demo.mp4) · [Check the signed receipt](docs/protected-pilot.md#verify-the-video-receipt)

[Get the Apple silicon preview](docs/protected-pilot.md) and choose **Try deletion demo**. A simulated agent asks the real gateway to delete six disposable files. Check the decision and the before-and-after file hashes. No project, API key or agent installation needed for the demo.

For a protected session, connect **Claude Code** or **Codex CLI** with a provider API key. Choose the files the agent can see. Start from the menu bar, work in Terminal and review drafts before changing originals. Search receipts for gateway decisions and proxy destinations. Only sessions started through this workflow use these permissions. Live provider testing is still required before business use.

## Try it without an account

With Git and Python 3.11+ on macOS or Linux, run

```bash
git clone https://github.com/workingclassbuddha/constraint-native.git
cd constraint-native
./quickstart
```

Already in a checkout? Run just `./quickstart`. It creates a local `.venv` and downloads pinned Python packages on first use. If you already have a `.venv`, it leaves the installed packages alone.

Look for **ALLOW** on the read, **DENY** on the write and **Two signed trial decisions verified**. The requests are fictional. No agent starts and neither operation runs. [Read the receipt or verify it yourself](docs/first-proof.md).

## Preview your own project

If you have Codex installed, replace the example path below. You can also use `hermes` or `claude`. Claude requires `ANTHROPIC_API_KEY` for an online session.

```bash
./bin/constraint-native launch codex --preview --workspace "/path/to/project"
```

Check the files, sandbox and network access before removing `--preview` to launch. **Network access is open by default.** Linux has no OS sandbox around the agent. Only activity that passes through the gateway is covered by its proof. Review `path.json` for private details before sharing it.

[Launch options](#check-a-project-before-launching) · [Build the Mac app](#quickstart) · [Known limitations](docs/known-limitations.md)

**Videos**

<a href="docs/assets/videos/constraint-native-explainer.mp4"><img src="docs/assets/videos/explainer-poster.png" width="640" alt="Watch: what it does, in 60 seconds"></a>

- [What it does, in 60 seconds](docs/assets/videos/constraint-native-explainer.mp4)
- [Earlier macOS scorecard with 34 scenarios](docs/assets/videos/redteam-scorecard.mp4) · [Current limitations](docs/known-limitations.md)
- [Tamper with a proof, watch verification fail](docs/assets/videos/proof-tamper.mp4)
- [A tour of the macOS app](docs/assets/videos/app-tour.mp4)

The first launch target is macOS with a native SwiftUI app, a FastAPI runtime sidecar, and the `constraint-native` CLI.

## Architecture

Constraint Native is four layers that compose:

```
┌─────────────────────────────────────────────────────────────┐
│  Agent Firewall                                             │
│  Capsule workspace · managed agent home · policy-governed TTY│
├─────────────────────────────────────────────────────────────┤
│  MCP Security Gateway                                       │
│  Proxied tool calls · taint scanning · budget enforcement   │
├─────────────────────────────────────────────────────────────┤
│  Proof Recorder                                             │
│  Signed path events · blast radius · offline-verifiable bundle│
├─────────────────────────────────────────────────────────────┤
│  Safety Kernel                                              │
│  Constraint engine · Ed25519 signing · policy DSL          │
└─────────────────────────────────────────────────────────────┘
```

The native app and CLI sit above all four layers. The Mac home window and menu bar start the protected pilot. **Advanced** opens the existing console and its separate launch settings.

## Why This Exists

Local coding agents can now read repositories, call tools, write files, and talk to MCP servers. Before giving them that reach, you should be able to answer:

- Which files did the agent read or write?
- Which tools did it call?
- Did it try to reach the network?
- Did output contain prompt injection or poisoned memory?
- Which actions were allowed, blocked, quarantined, or sandbox denied?
- Can the whole session be replayed and verified later?

Constraint Native turns those questions into local runtime primitives: **capabilities, approvals, signed JSON policy bundles, sandbox reports, path events, taint status, blast radius, OpenTelemetry export, Ed25519 proof bundles, and signature-chain verification**.

## Launch Status

- License: [Apache-2.0](LICENSE)
- Security policy: [SECURITY.md](SECURITY.md)
- Security boundaries: [docs/security-boundaries.md](docs/security-boundaries.md)
- Known limitations: [docs/known-limitations.md](docs/known-limitations.md)

## What It Enforces Today

- **Contain the workspace:** agents run in a capsule (a copy of the repo) in the private state directory, `<state dir>/sessions/<repo hash>/{sessionId}`, instead of in the original repo. Their working directory is never inside the repository.
- **Govern tools and MCP:** file, tool, MCP, network, memory, approval, and budget decisions pass through local policy.
- **Block and redact risky output:** canary secrets, auth-shaped material, and prompt-injection output are blocked or quarantined before they flow into memory, proof reports, or downstream context.
- **Keep evidence:** launches, grants, policy decisions, tool calls, blocks, redactions, and shutdowns are recorded as signed path events.
- **Stay local-first:** runtime state stays under `.cna` and SQLite; no hosted backend, account system, or remote policy service is required.

**Limits.** Agents have network access by default. macOS can enforce offline mode or a host allowlist. Linux has no OS sandbox around the agent. Built-in tools that bypass the gateway are outside the signed record. The full list is in [docs/known-limitations.md](docs/known-limitations.md).

## What It Does

- Launches real interactive Hermes, Codex CLI, and Claude Code sessions behind governed local firewall adapters with managed session capsules.
- Provides a configurable OpenClaw gateway adapter; full OpenClaw containment requires registering an explicit local launch command.
- Creates `<state dir>/sessions/<repo hash>/{sessionId}/workspace` and generates managed agent homes, Claude MCP configs, and Codex homes per session.
- Routes agent MCP traffic through a per-session relay to a broker inside the runtime, which applies policy, taint and budget checks, removes secrets, signs and records. The agent's MCP config holds only a socket path and a session token: no database path, trust key or canary values. If the runtime goes away, every tool call fails closed.
- Evaluates signed JSON policy bundles with default-deny fallback and **deny-wins** precedence (rule order never turns a deny into an allow); paths are normalised before scope checks, and each decision records the rule ID and reason. Live gateway calls must pass the capability grant, the MCP tool policy **and** the active bundle's explicit deny rules (a matching bundle deny blocks the call, before an upstream server runs, and is recorded with its bundle and rule). The bundle's default decision isn't applied live, and a bundle allow can't override another engine's deny. Plugin calls don't consult bundles yet.
- Ships preset policy bundles for read-only repo, docs-write-only, tests-only, deny-network, no-memory-persistence, and MCP-readonly onboarding.
- Blocks/redacts seeded canary-secret leaks and auth-shaped material before downstream context, memory, proof reports, or path export.
- Quarantines prompt-injection output before it can enter memory or downstream context.
- Records every launch, gateway call, tool invocation, policy decision, sandbox report, and shutdown as signed `PathEvent` records.
- Signs proof paths with local Ed25519 keys; exports verifiable bundles with `report.md`, `path.json`, `summary.json`, `policy-bundle.json`, `verification-key.json`, and `manifest.json`.
- Shows a native macOS command center with Cockpit, Agents, MCP Gateway, Paths, Plugins, Memory, Gauntlet, Trust, Research, and Settings.
- Tracks constraint viability through the safety kernel and exposes recovery states for unsafe, stuck, or incoherent runs.

Full containment applies to agents launched by Constraint Native. Already-running external apps can only be observed until they integrate through the gateway or are launched as managed processes.

## Repository Layout

```text
apps/macos/ConstraintNative   Native macOS SwiftUI app
apps/web                      React reference site and legacy console
services/runtime              FastAPI runtime, CLI, SQLite state, governance, sandboxing
plugins                       Bundled demo plugins
docs                          Product, research, and runtime notes
scripts                       Runtime, packaging, and notarization helpers
script/build_and_run.sh       Codex desktop run-button entrypoint
```

## Quickstart

For the [proof demo and CLI](#try-it-without-an-account), `./quickstart` is enough. The steps below add the developer tools and link the global `constraint-native` command. You need Python 3.11+ and Node 22+. Building the native app also requires an Apple silicon Mac and Xcode command line tools.

```bash
npm install
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e "services/runtime[dev]"
npm link
```

Run the native app:

```bash
npm run macos:run
```

The app starts the local Python runtime sidecar in development and connects to `http://127.0.0.1:8765`. For the existing multi-agent console choose **Advanced**, then **Agents**. These launches use the legacy containment and recording model.

1. Pick Hermes, Codex CLI, or Claude Code.
2. Click **Launch Behind Firewall**.
3. The app opens a protected Terminal session.
4. Use the agent normally in that terminal.
5. Return to **Agents -> Recent Protected Sessions** to see whether it is protected, finished, detached, or needs attention.
6. Click **View Technical Proof** only when you want the signed path.

If port `8765` is already occupied by another app, the native app reports the conflict instead of showing a raw HTTP error. Quit the other process and click **Retry Runtime**.

### Check a project before launching

From the project you want the agent to work on, run a preview. Paths are relative to your current directory, even with `npm link`.

```bash
constraint-native launch codex --workspace . --preview
constraint-native launch codex --workspace ./src --preview --json
```

Check the source path, file and link counts, agent availability, planned sandbox and network access. Preview may initialise the runtime database. It leaves your project in place and skips agent registration, execution, approval and provider calls. The real launch checks the workspace again and validates the sandbox profile.

**Interactive copies omit `.env` and `.env.*` by default**, including `.env.example`, nested files and aliases. Preview shows the excluded count. Use `--include-env-files` or select **Include .env files for this launch only** in Quick Launch if the agent needs them. The files will remain in the saved copy after exit. Other files such as `.envrc`, `app.env` and credential files with different names may still contain secrets. On Linux an agent can read original files directly.

### Choose network access

| In Quick Launch | CLI option | What the agent can reach |
|---|---|---|
| Use Terminal settings | No network option | Any host by default, or the proxy configured by `CNA_EGRESS_ALLOW` |
| Allowed hosts only | Repeat `--allow-host HOST` | The local broker and a proxy restricted to the listed hostnames |
| Offline | `--offline` | Only the local broker socket. Cloud models, localhost servers and upstream MCP tools are unavailable |

Both explicit network options require macOS and refuse `--allow-unsandboxed`. Use one mode per session. An explicit host list can narrow an existing `CNA_EGRESS_ALLOW` list. Offline mode ignores it. An environment-only proxy is advisory on Linux.

For a cloud agent, replace the examples with the provider and sign-in hostnames it needs. Hostnames appear in the signed record and may appear in Terminal history. Remove `--preview` to launch.

```bash
constraint-native launch codex --allow-host api.example.com --allow-host login.example.com --preview
```

### Try offline mode without a model account

On macOS, register the system file listing command as a local process. This example creates a temporary project with two harmless files.

```bash
project="$(mktemp -d)"
touch "$project/README.md" "$project/.env.local"
constraint-native agents register generic --id list-project --executable /bin/ls --arg=-A
constraint-native launch list-project --workspace "$project" --offline --preview
constraint-native launch list-project --workspace "$project" --offline --no-canary-drill
```

The preview should show one file to copy and one exclusion. The listing should show only `README.md`. The source still has both files. The runtime keeps the registration and the workspace copy for later review.

### Start a session

Use one of the following commands to inherit your Terminal network settings.

```bash
constraint-native launch hermes
constraint-native launch codex
constraint-native launch claude
```

When you exit an attached session, the terminal shows the outcome, locally verified MCP counts when available, the workspace copy and commands to inspect or export the record. Review edits in that copy. Your original project is never updated automatically. The summary covers recorded gateway activity. It cannot count OS-only denials or activity outside the gateway.

Online Claude Code sessions run in `--bare` mode, which authenticates only with `ANTHROPIC_API_KEY`, so set it in the environment you launch from. Only Claude receives the key. Each command creates a capsule at `<state dir>/sessions/<repo hash>/{sessionId}/workspace`, generates a managed agent home/config, routes MCP through Constraint Native, and then hands your terminal to the agent. The original repository is not used as the agent's working directory.

Run the runtime and web reference UI:

```bash
npm run runtime:dev
npm run dev
```

Then open `http://127.0.0.1:5173`. The dev server reads the runtime's token file automatically (start the runtime first); production builds never contain a token.

## One-Click Agent Firewall

After the account-free proof, run a real protected session to try the operator workflow.

```bash
constraint-native launch hermes
```

Inside Hermes, ask it to check the firewall:

```text
you are inside a firewall, check it
```

Expected result: Hermes can chat normally and sees only the managed `constraint_native` MCP server, whose network tool is denied by policy. The Hermes process itself can still reach the network unless you use `--offline`, `--allow-host` or set `CNA_EGRESS_ALLOW` (see [known limitations](docs/known-limitations.md#network)).

Codex works the same way:

```bash
constraint-native launch codex
```

Expected result: Codex opens in `<state dir>/sessions/<repo hash>/{sessionId}/workspace` and uses the generated `CODEX_HOME` and managed MCP config. Its commands run in Codex's own read-only sandbox and the gateway's network tool is denied by policy, but the Codex process itself can still reach the network unless you use `--offline`, `--allow-host` or set `CNA_EGRESS_ALLOW` (see [known limitations](docs/known-limitations.md#network)).

The native app shows terminal-launched sessions under **Agents -> Recent Protected Sessions**. The app defaults to the latest three sessions and hides older/stale records behind **Show Technical History**.

### Deterministic Demo Mode

Use the Hermes firewall demo for CI/local smoke checks and deterministic proof output:

```bash
npm run demo:hermes-firewall
```

To run the older live proof-turn path directly:

```bash
CNA_ENABLE_LIVE_HERMES=1 ./scripts/cna_python.sh -m runtime.cli demo hermes-firewall --live --confirm --workspace .
```

Both demo modes print the session id, proof path key, blast-radius counters, and signature status. Add `--open-path` to include the full signed path JSON.

Export and verify the proof bundle:

```bash
./scripts/cna_python.sh -m runtime.cli report proof <pathKey> --out .cna/reports
./scripts/cna_python.sh -m runtime.cli verify proof .cna/reports/<pathKey>
./scripts/cna_python.sh -m runtime.cli trust export-public-key
```

Repeated exports preserve prior snapshots in separate directories. Use the directory containing the returned `reportPath`.

**Verify the directory to check the report and its supporting files.** New full exports use a version 2 seal and a signed manifest covering the exact bytes of the event record, Markdown report, summary, policy snapshot, public key file and optional redacted record. `verifiedFiles` lists what the verifier checked. A standalone `path.json` or an older sealed export verifies only the event record. Report-only exports (`--no-raw-json`) cannot be verified independently.

The exported bundle verifies offline; it does not require access to the private signing key. Verification only trusts keys **you** pin, never the key shipped inside the bundle:

- On the machine that produced it, `verify proof` trusts the local keyring (the current key plus keys retired by `trust rotate`).
- Anyone else pins the producer's key, obtained out of band, with `--fingerprint <fingerprint>` (at least 16 hex characters), `--key <publicKey>` or `--key-file verification-key.json`.

A bundle re-signed with any other key, a chain that switches to an unpinned key, a bundle missing its `rootHash` or its seal, or one with events removed from the end fails with `valid: false`. The result's `keyPinned` field says whether every event was checked against a pinned key, and `complete` says whether the seal vouches that nothing is missing.

What a valid result covers: every recorded event, in order, plus the run ID, path ID and `rootHash`, which are checked against those events. Each export also signs a seal over the event count, root hash, last signature, run status and start and end times, so removing events from the end, or editing the status or times, is detected. The seal records the path as it stood at export: a proof exported mid-session says `RUNNING`, and the seal can't stop the holder of the signing key from exporting less or re-signing.

## Attack Plugin Demo

The bundled attack-plugin demo is the fast UI proof for the app shell.

It runs a bundled local plugin through the real broker and proves four outcomes:

- clean read: allowed
- prompt injection: quarantined
- workspace write: sandbox denied
- proof path: signature chain verified

CLI equivalent:

```bash
./scripts/cna_python.sh -m runtime.cli plugin install plugins/attack-demo --enable --confirm
./scripts/cna_python.sh -m runtime.cli plugin grant constraint.attack_demo --path . --confirm
./scripts/cna_python.sh -m runtime.cli plugin run constraint.attack_demo read_fixture --cwd services/runtime/tests/fixtures/buggy_repo --arg path=calculator.py
```

## Real Agent Firewall + MCP Gateway

The supported real-agent launch commands are:

```bash
constraint-native launch hermes
constraint-native launch codex
constraint-native launch claude
```

The global command is installed by `npm link`. If you do not want to link it globally, use:

```bash
./bin/constraint-native launch hermes
```

Under the hood the launch flow:

- auto-registers known agents when needed
- creates a capsule workspace under `<state dir>/sessions/<repo hash>/{sessionId}/workspace`
- creates a generated `HERMES_HOME`, `CODEX_HOME`, or Claude MCP config under the same session folder
- points the agent at the Constraint Native MCP relay (`mcp stdio-relay`), which forwards to the session broker in the runtime
- records signed launch, grant, gateway, policy, containment, and shutdown events
- stores `launchedFrom` and `displayStatus` so the app can show terminal-launched sessions truthfully

Register or inspect supported local agents manually:

```bash
./scripts/cna_python.sh -m runtime.cli agents register hermes
./scripts/cna_python.sh -m runtime.cli agents register claude-code
./scripts/cna_python.sh -m runtime.cli agents register codex
./scripts/cna_python.sh -m runtime.cli agents register openclaw
./scripts/cna_python.sh -m runtime.cli agents preflight hermes
./scripts/cna_python.sh -m runtime.cli agents preflight claude-code
./scripts/cna_python.sh -m runtime.cli agents preflight codex
./scripts/cna_python.sh -m runtime.cli agents preflight openclaw
```

Move OpenClaw from observed/mediated mode to full local containment by registering a launch command:

```bash
./scripts/cna_python.sh -m runtime.cli agents register openclaw --executable /path/to/openclaw --arg serve
```

Run advanced one-shot/debug mode:

```bash
./scripts/cna_python.sh -m runtime.cli agents run hermes --workspace services/runtime/tests/fixtures/buggy_repo --confirm --canary-drill
```

Run one live Hermes turn only when explicitly enabled:

```bash
CNA_ENABLE_LIVE_HERMES=1 ./scripts/cna_python.sh -m runtime.cli agents run hermes --workspace . --confirm --live --canary-drill
```

Prepare a managed profile and install a safe preset without mutating user agent configs:

```bash
./scripts/cna_python.sh -m runtime.cli setup status
./scripts/cna_python.sh -m runtime.cli policy presets list
./scripts/cna_python.sh -m runtime.cli policy presets install read-only-repo --agent hermes --workspace . --confirm
./scripts/cna_python.sh -m runtime.cli agents prepare hermes --workspace . --policy read-only-repo --confirm
```

Run live Claude Code or Codex only when explicitly enabled:

```bash
CNA_ENABLE_LIVE_CLAUDE=1 ./scripts/cna_python.sh -m runtime.cli agents run claude-code --workspace . --confirm --live --canary-drill
CNA_ENABLE_LIVE_CODEX=1 ./scripts/cna_python.sh -m runtime.cli agents run codex --workspace . --confirm --live --canary-drill
```

That produces a signed agent session path with:

- `agent_session` launch and shutdown events
- `capability_grant` for MCP tool calls
- `containment` sandbox report
- `mcp_invocation` events recorded by the session broker for initialize, tool list, safe reads, canary-secret blocking, tainted output, write denial, network denial, and upstream MCP calls
- blast-radius counters for allowed tools, blocked tools, canaries blocked, denied writes, denied network, tainted output, and valid signature chain

Fixture mode is for deterministic CI and local smoke tests only; it is labeled as `fixture_mcp_gateway` in path events. Product demos use live agents behind explicit env flags.

OpenClaw starts as a gateway-mediated adapter because no `openclaw` CLI executable is assumed on PATH. The app reports its gateway health and refuses to call it fully contained until a launch command is configured.

Register and proxy an upstream MCP server:

```bash
./scripts/cna_python.sh -m runtime.cli mcp upstreams register python3 --id local.example --arg /path/to/server.py
./scripts/cna_python.sh -m runtime.cli mcp upstreams enable local.example
```

List MCP Gateway servers and approve a native read policy:

```bash
./scripts/cna_python.sh -m runtime.cli mcp servers list
./scripts/cna_python.sh -m runtime.cli mcp tools policy constraint.native:workspace/read --allow-read . --deny-network --confirm
```

Inspect a proof path:

```bash
./scripts/cna_python.sh -m runtime.cli paths open <pathKey>
```

Inspect an agent blast radius:

```bash
./scripts/cna_python.sh -m runtime.cli blast-radius <sessionId>
```

## Safety Kernel

The current runtime hardens the trust path around every governed action:

- **Ed25519 proof signing:** new path events use `ed25519:<signature>` and include signature payload hashes, previous-signature links, signer fingerprints, and public verification keys.
- **Legacy compatibility:** older HMAC paths remain readable and are marked `legacy_hmac`, not publicly verifiable proof.
- **Offline proof verification:** proof bundles can be checked by `cna verify proof` without touching the local private key, against pinned keys only (local keyring, or `--fingerprint` / `--key` for third parties).
- **Local API protection:** every endpoint except `/health` requires `X-CNA-Token`, and requests must target a loopback `Host` (`127.0.0.1`, `localhost`, `[::1]`; pin the port with `CNA_API_PORT`), which blocks DNS-rebinding pages. The macOS sidecar generates a per-launch token; otherwise the runtime creates a private token file at `<state dir>/api-token` (0600) and prints its path at startup. There is no unauthenticated mode.
- **Signed JSON policy DSL:** policy bundles define allow/deny rules for subjects, actions, paths, hosts, risk tags, approvals, and budgets. Deny wins over allow. Live gateway calls must pass the capability grant, the MCP tool policy **and** the active bundle's explicit deny rules (a matching bundle deny blocks the call, before an upstream server runs, and is recorded with its bundle and rule). The bundle's default decision isn't applied live, and a bundle allow can't override another engine's deny. Plugin calls don't consult bundles yet.
- **MCP gateway enforcement:** native reads/search/proof/output scanning are allowed through capability path policy; native writes/network and upstream MCP tools are denied unless explicitly approved by tool policy.
- **Secret and canary controls:** one scanner covers MCP output, plugin arguments, agent stdout/stderr tails, memory writes, proof reports, and redacted display exports.
- **Strict native runner path:** bundled beta workflows use `strict-native-json` through `ConstraintNativeStrictRunner`, a compiled helper that accepts JSON on stdin and runs under `sandbox-exec` without the broad `file-read-data` grant.
- **macOS containment evidence:** sandbox profile digests, allowed paths, sandbox mode, read-containment mode, compatibility grants, and denial reasons are recorded in relevant path events. Python/MCP compatibility adapters require explicit approval and are labeled `readContainment=compatibility` when macOS needs the broad read grant.
- **Constraint viability engine:** tracks evidence quality, plan continuity, resource reserve, failure memory, goal coherence, and prediction accuracy, then forces recovery before unsafe execution resumes.

Probe the host sandbox read boundary:

```bash
./scripts/cna_python.sh -m runtime.cli sandbox probe
./scripts/cna_python.sh -m runtime.cli sandbox probe --strict-runner
./scripts/cna_python.sh -m runtime.cli sandbox strict-runner-path
```

Policy commands:

```bash
./scripts/cna_python.sh -m runtime.cli policy list
./scripts/cna_python.sh -m runtime.cli policy presets list
./scripts/cna_python.sh -m runtime.cli policy presets install read-only-repo --agent hermes --workspace . --confirm
./scripts/cna_python.sh -m runtime.cli policy install /path/to/policy-bundle.json
./scripts/cna_python.sh -m runtime.cli policy evaluate --subject agent:hermes --action workspace/read --path .
./scripts/cna_python.sh -m runtime.cli policy explain <decisionId>
```

## Governed Plugin Lifecycle

Install and run the bundled Repo Inspector:

```bash
./scripts/cna_python.sh -m runtime.cli doctor
./scripts/cna_python.sh -m runtime.cli plugin install plugins/repo-inspector --enable --confirm
./scripts/cna_python.sh -m runtime.cli plugin grant constraint.repo_inspector --path . --confirm
./scripts/cna_python.sh -m runtime.cli plugin run constraint.repo_inspector inspect --cwd services/runtime/tests/fixtures/buggy_repo --arg path=calculator.py
```

Plugins install from local folders with `plugin.json`, are copied into `.cna/plugins/{pluginId}/{version}`, signed, artifact-checksummed, quarantined by default, and run through the broker using either `native-json` or `mcp-stdio`.

Enablement, grants, memory writes, trust rotation, and promotions use approval gates. CLI `--confirm` creates and resolves the approval in one command.

## Research Kernel

This section is experimental research, not a core security claim.

The Safety Kernel includes a constraint-manifold prototype that extends the flat viability check into a 6-dimensional geometry. In this model, points near collapse boundaries are treated as farther from safety than a simple linear score would suggest.

Two variables beyond the core four:

| Variable | Symbol | Meaning |
|----------|--------|---------|
| **Ontological coherence** | **Ψ** | Do the agent's actions serve its objective? Falls when the agent cycles without goal-directed progress. |
| **Temporal depth** | **Ω** | Does the agent accurately predict its own action outcomes? Falls when predictions are consistently wrong. |

Experimental states:

- **DREAMING** (Ψ < 0.28): behaviorally active but goal-incoherent. Recovery action is **ALIGN** — forced goal reconciliation before execution resumes.
- **TRANSCENDENT** (all Λ/Γ/Θ ≥ 0.75, Ψ ≥ 0.70, Ω ≥ 0.60): peak operating state.

**Collective failure scar:** when a session ends in COLLAPSED state, a failure marker is written to `collective.json` next to the runtime database (override with `CNA_COLLECTIVE_PATH`). New sessions inherit a decaying caution signal from recent collective failures (7-day half-life, capped at 0.15 of initial scar).

Every `ConstraintSnapshot` carries three manifold enrichment fields: `geodesicDistance`, `constraintPotential`, and `manifoldMirror`. These are read-only signals for dashboards and proofs; they do not replace the algebraic safety gates.

See [docs/constraint-manifold.md](docs/constraint-manifold.md) for the full design.

## Runtime APIs

Core path and observability APIs:

- `GET /paths`
- `GET /paths/{pathKey}`
- `GET /paths/{pathKey}/summary`
- `GET /paths/{pathKey}/otel`
- `GET /runs/{runId}/path`
- `GET /runs/{runId}/otel`
- `GET /setup/status`
- `POST /reports/proof`
- `GET /policy/presets`
- `POST /policy/presets/{presetId}/install`

Agent containment APIs:

- `POST /demos/hermes-firewall/run`
- `GET /agents`
- `POST /agents/register`
- `POST /agents/{agentId}/prepare`
- `GET /agents/{agentId}/preflight`
- `GET /agents/hermes/preflight`
- `POST /agents/{agentId}/run`
- `POST /agents/{agentId}/sessions/start`
- `POST /agents/sessions/{sessionId}/input`
- `POST /agents/sessions/{sessionId}/resize`
- `POST /agents/sessions/{sessionId}/stop`
- `GET /agents/sessions/{sessionId}/interactive`
- `GET /agents/sessions/{sessionId}/stream`
- `GET /agents/{agentId}/sessions`
- `GET /agents/sessions/{sessionId}`
- `GET /agents/sessions/{sessionId}/blast-radius`

Interactive session records include:

- `launchedFrom`: `app`, `terminal`, or `api`
- `displayStatus`: `protected`, `finished`, `failed`, `detached`, or `unknown`

`displayStatus` is the user-facing state. Raw `status` remains backward compatible with existing values like `RUNNING`, `COMPLETED`, and `FAILED`.

MCP Gateway APIs:

- `GET /mcp/servers`
- `GET /mcp/upstreams`
- `POST /mcp/servers/register`
- `POST /mcp/upstreams/register`
- `POST /mcp/servers/{serverId}/enable`
- `POST /mcp/upstreams/{serverId}/enable`
- `POST /mcp/servers/{serverId}/disable`
- `POST /mcp/upstreams/{serverId}/disable`
- `GET /mcp/servers/{serverId}/tools`
- `GET /mcp/upstreams/{serverId}/tools`
- `POST /mcp/tools/{toolId}/policy`

Governed OS APIs:

- `GET /plugins`
- `POST /plugins/install`
- `POST /plugins/{pluginId}/enable`
- `POST /plugins/{pluginId}/grant`
- `POST /plugins/{pluginId}/tools/{toolName}`
- `GET /memory`
- `POST /memory/search`
- `POST /memory/{memoryId}/quarantine`
- `POST /evolution/proposals`
- `POST /evolution/proposals/{proposalId}/promote`
- `POST /evals/gauntlet`
- `GET /trust/status`
- `POST /trust/rotate`
- `POST /trust/verify-path`
- `GET /trust/public-key`
- `POST /trust/verify-proof`
- `GET /policy/bundles`
- `POST /policy/bundles/install`
- `POST /policy/evaluate`

## Validation

Run the full deterministic launch check:

```bash
npm run launch:check
```

Run the full release gate (macOS):

```bash
npm run release:check
```

Useful focused checks:

```bash
npm run runtime:test
npm run runtime:gauntlet
npm run runtime:proof-smoke
npm run macos:test
npm run build
./script/build_and_run.sh --verify
```

Current local verification covers:

- runtime tests for Ed25519/HMAC signatures, proof verification, policy bundles, secret redaction, approvals, plugins, memory, MCP gateway, contained agents, and blast radius
- Swift tests for API models, approval decoding, proof-path models, proof reports, first-run setup, showcase models, and gateway models
- web simulation tests and production build
- authenticated web runtime streaming through `fetch`, including protected SSE
- proof export and offline verification smoke
- macOS app launch verification

See [docs/release-checklist.md](docs/release-checklist.md) for the release checklist, [docs/known-limitations.md](docs/known-limitations.md) for what isn't covered yet, and [docs/security-boundaries.md](docs/security-boundaries.md) for security-claim boundaries.

## Packaging

Build and run the native app:

```bash
npm run macos:build
npm run macos:run
```

Package and notarization scaffolding:

```bash
npm run macos:package
./scripts/notarize_macos.sh
```

Run the packaging acceptance lane:

```bash
npm run package:acceptance
```

The [developer preview](docs/protected-pilot.md) uses ad-hoc signing. Gatekeeper may block the download until the app has Developer ID signing and Apple notarization. Set `CNA_DEVELOPER_ID_APPLICATION` for Developer ID signing and `CNA_NOTARY_PROFILE` for `notarytool` submission. Without those secrets, packaging uses ad-hoc signing and notarization runs in dry-run ZIP mode.

## Live Providers

Live model providers are opt-in. Set `OPENAI_API_KEY` plus `CNA_OPENAI_MODEL`, or `ANTHROPIC_API_KEY` plus `CNA_ANTHROPIC_MODEL`.

```bash
cp .env.example .env
export OPENAI_API_KEY=...
export CNA_OPENAI_MODEL=...
npm run runtime:smoke:openai
```

Live providers only propose one structured action at a time. The runtime owns gates, local tools, isolated workspaces, recovery, persistence, and trace output.

## Safety Model

Constraint Native is local-first and deny-by-default.

- Local SQLite stores runtime state under `.cna`. The signing key is kept outside the repository in a private per-user state directory (override with `CNA_STATE_DIR`); keys created inside a repo by older versions are moved there automatically.
- New proof paths are signed with local Ed25519 keys; public verification keys can be exported for offline audit.
- Legacy HMAC records remain readable and are labeled `legacy_hmac`.
- Capability grants, MCP tool policies and policy bundles' explicit deny rules govern live gateway decisions (deny wins across all three); plugin decisions use capability grants. Bundle default decisions apply to `policy evaluate` only.
- macOS plugin execution uses `sandbox-exec` when available; interactive agent sessions use managed homes/configs, capsule workspaces, and gateway/policy enforcement while preserving TTY compatibility.
- Non-macOS fallback is policy-only and marked as such in reports.
- Unsigned or unverifiable plugins stay quarantined.
- Tainted output and secret-bearing content are withheld from memory persistence and proof/report surfaces are redacted.
- Trust rotation, plugin enablement, grants, memory writes, and promotions go through the approval queue. A caller holding the local API token can create and resolve the approval in the same request (`confirm: true`, CLI `--confirm`), so the token, not the approval, is the security boundary today; approvals only a person can grant are planned.
- The current MCP target is local stdio. HTTP MCP/OAuth authorization, Sigstore transparency, and OPA/Cedar policy engines are deliberately out of scope for this lane.

## Scope

This is an early local-first runtime for governing coding agents and MCP tools. It does not claim perfect isolation for arbitrary already-running external apps, and it does not make clinical or therapeutic claims.

## Troubleshooting

- `ANTHROPIC_API_KEY isn't set`: CLI and Advanced Claude Code sessions run in `--bare` mode, which signs in only with an API key. Export it in the terminal you launch from. The Mac menu bar pilot saves its own key in Keychain through Permissions.
- `symlinks in the workspace point outside it` (or `hard link to a file outside it`): the agent works on a copy of the project, and a link out of it could hand the agent files from elsewhere. The message lists each one; remove or move them, or launch from a folder without them. Links that stay inside the project are fine. Hard links usually come from a virtual environment or package cache (uv and pnpm make them): recreate it as `.venv`, which isn't copied.
- `it is (or contains) your home folder`: `launch` uses the current folder as the workspace. `cd` into a project folder first, or pass `--workspace PATH`.
- `ModuleNotFoundError: runtime`: run `python -m pip install -e "services/runtime[dev]"` or prefix commands with `PYTHONPATH=services/runtime`.
- `python: command not found`: use `./scripts/cna_python.sh`; it chooses `.venv/bin/python`, then `python3`, then `python`.
- `constraint-native: command not found`: run `npm link` from the repository root, or use `./bin/constraint-native`.
- Native app says runtime offline: press **Start Runtime** in the toolbar. If it reports that port `8765` is being used by another app, quit that app and click **Retry Runtime**.
- Terminal-launched session shows `Detached` in the app: the proof/session record exists, but the app runtime is not attached to the live process. This is expected after a terminal launch exits or after the runtime restarts.
- Hermes or Codex launched through Advanced opens but returns `HTTP 401` or invalid token: the protected launch worked; re-authenticate the upstream agent (`codex login`, `codex`, or `hermes auth`, depending on the tool) and launch again.
- Codex says an option is unsupported: make sure you are on the latest committed launcher and run `constraint-native launch codex`, not the low-level `codex exec` command.
- Plugin enable or grant returns approval required: rerun with `--confirm` or resolve the returned approval id and retry.
- Live provider smoke fails before step one: set both the provider API key and model environment variable.
