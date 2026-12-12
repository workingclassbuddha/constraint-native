# Security Boundaries

Constraint Native is a local-first Agent Firewall and MCP Security Gateway. This document describes what the alpha does and does not claim.

## Boundary Model

Constraint Native provides strongest guarantees when it owns the launch boundary:

- the agent is launched by Constraint Native
- the agent receives a managed home/config under `.cna`
- work happens inside `<state dir>/sessions/<repo hash>/{sessionId}/workspace`
- MCP/tool/file/network actions route through the local gateway and policy engine
- proof events are signed and exportable for offline verification

Already-running external apps can be observed or mediated only after they integrate through the gateway. They are not fully contained until Constraint Native owns their launch command, managed config, workspace, and tool path.

## Read Containment Modes

Runtime and proof records label read containment explicitly:

- `strict`: a bundled `strict-native-json` workflow runs through `ConstraintNativeStrictRunner` under `sandbox-exec` without a broad compatibility read grant.
- `compatibility`: write and network containment are enforced, but a Python or MCP compatibility adapter required explicit approval and a broad `file-read-data` compatibility grant.
- `policy-only`: `sandbox-exec` is unavailable or disabled, so broker policy is the enforcement boundary.

The UI and proof path must not describe compatibility or policy-only runs as strict read containment.

Probe the current host:

```bash
./scripts/cna_python.sh -m runtime.cli sandbox probe
./scripts/cna_python.sh -m runtime.cli sandbox probe --strict-runner
```

## Local API

The runtime listens on loopback and fails closed:

- Every endpoint except `/health` requires the `X-CNA-Token` header. The macOS sidecar generates a per-launch token; any other launch (including `npm run runtime:dev`) uses a private token file at `<state dir>/api-token`, created with 0600 permissions on first start. There is no unauthenticated mode.
- Every request, `/health` included, must carry a loopback `Host` header (`127.0.0.1`, `localhost` or `[::1]`, optionally pinned to `CNA_API_PORT`). This blocks DNS-rebinding attacks from web pages.
- Approvals are not a boundary against API callers: anything holding the token can approve a gated action in the same request with `confirm: true`. Protect the token. Interactive agents don't receive it in their environment, but without an OS sandbox an agent running as your user could read the token file.

## MCP Gateway

MCP upstream tools are default-denied until an approved tool policy exists. Approval pins the tool's name, description and input schema; if the upstream server later changes any of them, calls are denied and the tool is hidden from the agent until you approve it again. Tool descriptions with prompt-injection text are never listed and can't be approved. Approvals made before pinning existed must be renewed. Upstream output above 200k characters (2 MB on the wire) is rejected and recorded.

Native MCP reads still require capability and path policy. Native writes and network access remain denied unless explicitly approved by policy. Prompt-injection output, canary secrets, and auth-shaped material are blocked or quarantined before downstream context, memory persistence, proof reports, or display exports.

## Plugins

Bundled `repo-inspector` and `attack-demo` workflows are strict only when their manifest protocol is `strict-native-json` and the strict runner probe passes.

Python `native-json` plugins and `mcp-stdio` plugins are compatibility-only. They require an approved `plugin.compatibility.run` approval before execution and should be represented as compatibility containment in UI and proof output.

Unsigned or unverifiable plugins remain quarantined.

## Agent Launches

Hermes, Codex CLI, and Claude Code have primary launch paths:

```bash
constraint-native launch hermes
constraint-native launch codex
constraint-native launch claude
```

**Interactive workspace copies.** The default filter matches `.env` and `.env.*` case-insensitively at every depth, including template files and symlinks with those names. It also omits hard links to the same data, links to excluded files and the in-project regular file behind a dotenv symlink. Ordinary directories with matching names are traversed. This filter does not scan file contents. The CLI flag `--include-env-files` and API field `includeEnvFiles` restore the ordinary copy rules for one launch. Copies persist in the session folder. The signed launch event records the choice and the count of excluded entries. Preview JSON distinguishes `envFiles` (matching names) from `excludedEnvFiles` (all omitted entries, including aliases).

**macOS sandbox.** Each interactive agent runs under its own `sandbox-exec` profile. It restricts reads in the home folder, original project, installation and runtime state. The agent can read the workspace copy, managed home, private temp directory and required software. Rules protecting the signing key, API token, project state and sensitive home folders apply after those exceptions. The sandbox also blocks execution of `/usr/bin/security`. Writes are limited to the session directories and `/dev`. The runtime checks the profile before launch and signs its SHA-256 into the event record. A rejected profile stops the launch unless the user explicitly permits policy-only operation with `--allow-unsandboxed`. That fallback is recorded.

**Temporary files.** Interactive sessions point `TMPDIR`, `TMP` and `TEMP` at a private directory alongside the workspace, with mode `0700`. The macOS profile restricts file contents in `/private/tmp`, `/private/var/tmp` and `/private/var/folders` (RT-R6). Metadata lookup remains available. The broker may need a short socket path there, in which case the profile allows that exact socket. The runtime removes the private temp folder on session shutdown and keeps the workspace.

The table describes the adapter settings before the OS sandbox is applied. The session records the resulting restrictions in `containment` and explains them in `basis`.

| Agent | Built-in tools | File reads | File writes | Network from tools | OS sandbox |
|---|---|---|---|---|---|
| Claude Code | disabled (`--tools ""`) | only via the gateway, confined to the capsule | none | none (the agent still talks to its model API) | none yet |
| Codex CLI | on, under Codex's own `read-only` sandbox | **unrestricted** (Codex doesn't confine reads) | blocked by Codex's sandbox | blocked by Codex's sandbox (per OpenAI docs; macOS check owed) | none yet |
| Hermes | unknown: launched without `--yolo`, so its own approval prompts stay on; whether empty toolsets disable them isn't documented | not yet verified | not yet verified | not yet verified | none yet |
| Other registered processes | not governed | unrestricted | unrestricted | unrestricted | none yet |

Built-in tools that aren't routed through the gateway are neither blocked by Constraint Native nor recorded in the proof.

**Offline mode.** `--offline`, Quick Launch’s **Offline** setting and the interactive API’s `offline` flag require macOS enforcement. Only the local broker socket is allowed. The runtime skips the Hermes health check and auth copy, withholds Claude’s API key, and starts no egress proxy. The session broker exposes only the local inventory. It refuses network and upstream calls before discovery or execution and signs the denials. Other sessions retain their own settings. Offline mode takes precedence over `CNA_EGRESS_ALLOW` and rejects explicit host lists and policy-only fallback. `--no-live` alone does not restrict network access.

**Per-launch restrictions.** The CLI’s repeatable `--allow-host`, the macOS app’s **Allowed hosts only** option and the interactive API’s `allowedHosts` all require OS enforcement. Exact hostnames can narrow the environment list. They cannot expand it. The runtime checks the sandbox and the proxy before starting the agent. The signed launch event records the requested proxy hosts, and the signed sandbox event records the effective list. The profile covers the source project and the runtime installation separately, including when the project is outside the home directory.

**Network egress broker (opt-in).** Set `CNA_EGRESS_ALLOW` to a comma-separated host list (exact names, or `*.example.com` for subdomains) and each interactive session gets a per-session CONNECT proxy on `127.0.0.1` with its own credential. The agent's `HTTPS_PROXY`/`HTTP_PROXY` point at it; it tunnels only to listed hosts, refuses everything else (including plain HTTP), and records every attempt, plus byte counts per tunnel, as signed path events. On macOS the agent sandbox then denies direct connections, so the allowlist is enforced (red-team RT-N1, RT-N2: blocked; RT-N3, RT-N5: blocked and recorded). Off macOS it is **advisory**, because a process can ignore proxy settings, and sessions say so (`network: proxy-allowlist-advisory`). No hostnames are assumed for any agent; you choose the list.

**When network is open.** Without `--offline`, `--allow-host` or `CNA_EGRESS_ALLOW`, network is **open** for the agent process, sandboxed or not: it can connect to any host (RT-N4 is a documented gap). Claude Code still has no network *tools* (`network: none-via-tools`), but the CLI process talks to its model provider and could talk to anything else. The attached-terminal banner prints `Network: open` in this case. Set an allowlist that includes the agent's provider (for example `api.anthropic.com`) to close it; agents that need other hosts will fail until those are listed.

OpenClaw starts as a gateway-mediated adapter because no `openclaw` executable is assumed on `PATH`. Full OpenClaw containment requires registering an explicit launch command and enabling live OpenClaw runs.

## Proof Boundary

New proof paths use Ed25519 event signatures and previous-signature links. Exported proof bundles can be verified offline, and verification trusts only pinned keys: the local keyring on the producing machine, or a key or fingerprint the verifier supplies (`--key`, `--key-file`, `--fingerprint`). Keys embedded in a bundle are never trusted on their own. A key change mid-chain verifies only if the new key is pinned too, and bundles must carry a `rootHash`.

Full exports use a v2 seal and an Ed25519-signed manifest. Verification checks the manifest with the pinned seal key and compares its SHA-256 hashes against fixed filenames inside the bundle. The path digest includes the seal. A standalone record and older v1 sealed bundles retain record-only verification. Check `verifiedFiles` for the scope. The policy file is a snapshot at export time. Only recorded decisions establish which rules were applied during a run.

Only the runtime signs. The MCP server an agent launches is a relay that knows just a Unix socket path (0600, in the private state dir) and a per-session token. The runtime-side broker decides, executes, removes secrets from event data, signs and records; the token can't append arbitrary events, and it's revoked when the session ends. If the broker is unreachable, tool calls fail closed and nothing runs. The legacy self-signing `mcp stdio-gateway` is disabled unless `CNA_ALLOW_LEGACY_GATEWAY=1`.

Pinning only helps if the signing key is out of the agent's reach. The file-backed key lives in a private per-user state directory (`~/Library/Application Support/ConstraintNative/trust` on macOS, `$XDG_STATE_HOME/constraint-native/trust` or `~/.local/state/constraint-native/trust` elsewhere; override with `CNA_STATE_DIR`), never in the repository. Agent launches are refused if the key is inside the workspace or the runtime's `.cna` directory, or is supplied by environment variable, and launched agents don't receive trust, database or canary variables. On macOS the agent sandbox denies reads of that directory (RT-R4, RT-R5). Where a session ran policy-only (off macOS, or with `allowUnsandboxed`), a hostile agent running as your user could read it, so for those sessions a proof shows what the runtime recorded, not that the agent couldn't have forged it. The session's `containment.osSandbox` says which case applies.

The installed app keeps its runtime in `~/Library/Application Support/ConstraintNative Runtime` (sources, `.venv`, database and capsules), next to the state directory rather than inside it, so the key is never under the runtime's workspace root.

## What the proof records

The signed path is the runtime's record. It is complete for what passes through the runtime and silent about what the OS stops on its own.

**Recorded and signed:** session launch (agent, workspace, capsule path, the sandbox profile's SHA-256 and whether direct network was denied); every MCP tool call through the broker, allowed or blocked, with its policy decision; quarantined or blocked tool output (prompt injection, canaries, auth-shaped data); egress-proxy attempts and per-tunnel byte counts when a proxy is configured; the containment report and shutdown event, exactly once per session; plugin runs and approvals.

**Not in the proof:**

- **OS sandbox denials.** When the macOS sandbox refuses a file read, a write outside the capsule, a direct connection or a run of `/usr/bin/security`, the agent gets `Operation not permitted` and the runtime never sees it. The red-team scorecard labels these `blocked-unrecorded` (20 of 34 macOS scenarios, a label that also covers attacks refused before launch). The proof shows the sandbox profile that was applied, not each denial. macOS may log some denials to the unified log (`log show --predicate 'sender == "Sandbox"'`), which is outside the signed record.
- **Anything an agent's own built-in tools do** when they aren't routed through the gateway. Claude Code launches with them disabled; Codex and Hermes do not (see the table above).
- **The agent's traffic with its model provider**, and any other direct network use while network is open.
- **Things prevented before launch:** withheld environment variables (keys, tokens), hidden or unapprovable MCP tools.
- **Rejected local API requests** (bad token, foreign `Host`). They're refused before any handler runs and aren't logged.
- **Anything after the export.** Each exported proof carries a seal, signed with the same key, over its event count, root hash, last signature, run status and timestamps; `verify proof` rejects a proof without one and reports `complete: true` for a sealed one. That shows nothing was removed from the end and the status and times weren't edited, as of the moment of export. A proof exported mid-session is sealed as `RUNNING`. The seal is no defence against the holder of the signing key, who can export less or re-sign anything.

Legacy HMAC paths remain readable for compatibility, but they are marked `legacy_hmac` and are not publicly verifiable proof.

## Known Limitations

- Non-macOS fallback is policy-only unless a platform containment runner is added.
- Network is open for agent sessions unless you select offline mode or configure an allowlist (RT-N4).
- OS sandbox denials are not recorded in the proof (`blocked-unrecorded`).
- A proof is complete only as of its export, and only against people who don't hold the signing key.
- Programs that depend on hardcoded shared temporary paths may fail under the macOS sandbox.
- The app build is ad-hoc signed and not notarized; Gatekeeper rejects it until it is Developer ID–signed and notarized. For the alpha, install from source.
- Managed-agent and Python/MCP plugin sandbox reports may show `compatibility` read containment because those paths still need compatibility adapters.
- Live provider and live agent runs remain behind explicit environment gates.
- After exclusions, internal symlinks stay inside the copy. Symlinks pointing outside the project and hard links with unaccounted names prevent launch (RT-W5).
- Constraint Native does not make clinical, therapeutic, consciousness, or perfect-isolation claims.
