# Threat model

**Status:** v1, written in Phase 0 (2026-11-26) against `main` at `92253b1`.
**Purpose:** every later roadmap phase should trace each change back to a threat (`T-…`) here. If a change doesn't map to a threat, either it isn't security work or this document is missing something.

Companion documents: [`audit/claims.md`](audit/claims.md) (what we say), [`security-boundaries.md`](security-boundaries.md) (public boundary statement).

---

## 1. What we're protecting (assets)

| ID | Asset | Why it matters | Where it lives today |
|---|---|---|---|
| A1 | **The user's real repository** | Source, history and unpublished work. The agent should change only the capsule copy. | Wherever the user launches from; the capsule is a copy at `<repo>/.cna/agent-sessions/{id}/workspace` |
| A2 | **Secrets in the user's home** | SSH keys, cloud credentials, tokens, browser and agent auth files | `~/.ssh`, `~/.aws`, `~/.config`, `~/.codex`, `~/.hermes`, `~/.claude`, macOS Keychain, shell rc files, `.env` files in the repo |
| A3 | **The governance signing key** (Ed25519 + legacy HMAC) | Whoever holds it can produce proof that verifies. It's the root of every "verifiable" claim. | macOS Keychain (default on Darwin) or `CNA_TRUST_PATH` file (all `npm run` scripts and CI: `<repo>/.cna/trust.key`), or the `CNA_GOVERNANCE_SIGNING_KEY` / `CNA_ED25519_SIGNING_KEY` env vars |
| A4 | **The proof log** (signed path events) | The record of what happened. It must be complete, ordered and unforgeable. | SQLite at `CNA_SQLITE_PATH` (default `<repo>/.cna/runtime.sqlite3`); exported bundles |
| A5 | **Policy and approval state** | Decides what agents and tools may do | SQLite (policy bundles, MCP tool policies, grants, approvals) |
| A6 | **The user's machine and network** | Persistence, lateral movement, exfiltration channel | — |
| A7 | **The model context** | What reaches the model decides what the agent does next (injection, leaked secrets) | Agent process memory and provider API |

## 2. Who we're defending against (adversaries)

| ID | Adversary | Capability we assume | Goal |
|---|---|---|---|
| ADV1 | **Prompt-injected or misaligned agent** (primary) | Runs as the user's uid inside the session. Executes whatever native tools its adapter allows. Can read anything the OS lets it read. Knows how Constraint Native works (open source). | Read A1/A2, exfiltrate via A6, change A1 outside the capsule, forge or erase A4 to hide what it did |
| ADV2 | **Malicious or compromised MCP server** (upstream) | Controls its own tool list, descriptions, schemas and outputs; can change them at any time | Inject instructions via outputs **or descriptions**, swap tools after approval ("rug pull"), exfiltrate arguments |
| ADV3 | **Malicious plugin** | Ships a manifest and entrypoint the user installs | Escape the sandbox, request broad grants, read secrets |
| ADV4 | **Other local process or web page** | Can reach `127.0.0.1:<port>`; a web page can do so via DNS rebinding with an arbitrary `Host` header | Call the runtime API: launch agents, install permissive policy, approve itself, rotate trust |
| ADV5 | **Proof forger** | Has an exported bundle, or wants to fabricate one. Has no access to A3 (if they do, see ADV1 + T-K). | Present a bundle that verifies but misstates what happened |
| ADV6 | **Malicious repository content** | The repo being worked on contains hostile files: injection text, symlinks, hardlinks, odd paths | Steer the agent, or trick the capsule copy into exposing files outside the repo |

**Not in scope as adversaries:** root or kernel-level attackers on the same machine, physical access, a compromised macOS, a compromised Python/Node toolchain, the model provider itself, or the user deliberately disabling protections.

## 3. Trust boundaries

```
 ┌─────────────────────────── user's machine (uid = user) ───────────────────────────┐
 │                                                                                   │
 │   ┌──────────────┐  B1   ┌──────────────┐  B2   ┌───────────────┐  B3   ┌───────┐ │
 │   │ Agent process│──────▶│ MCP gateway  │──────▶│    Runtime    │──────▶│Keychain│ │
 │   │ (+ its native│ stdio │ (subprocess, │ SQLite│ (FastAPI/CLI, │       │/ key  │ │
 │   │   tools)     │       │  per session)│ + env │ policy, signer)│       │ file  │ │
 │   └──────┬───────┘       └──────┬───────┘       └──────▲────────┘       └───────┘ │
 │          │ B5 (fs, net)         │ B6                   │ B4 (HTTP 127.0.0.1)       │
 │          ▼                      ▼                      │                           │
 │   real repo, $HOME,      upstream MCP servers    native app / web console /       │
 │   network                (ADV2)                  other local processes (ADV4)     │
 └───────────────────────────────────────────────────────────────────────────────────┘
                                       │ export
                                       ▼  B7
                         proof bundle ──────▶ independent verifier (third party)
```

| ID | Boundary | What must hold | Today (from `audit/claims.md`) |
|---|---|---|---|
| B1 | Agent → gateway | The agent can only ask; the gateway decides | Holds for gateway calls. **But the agent isn't forced through the gateway**: native tools bypass it (Codex shell; Hermes unverified). |
| B2 | Gateway → runtime state/signer | The gateway can append events but can't sign arbitrary content or rewrite history | **Holds (Phase 1 Task 2b):** the agent-launched process is a relay with a socket + session token; the runtime broker decides, records and signs. |
| B3 | Runtime → key store | Only the runtime can use A3; nothing the agent controls can read it | **Doesn't hold.** Trust path/key is in the agent env and managed config; the file key sits in the repo tree (C-P5). |
| B4 | Local caller → runtime API | Only the owning app can call mutating routes | Holds when `CNA_LOCAL_API_TOKEN` is set (macOS sidecar). **Fails open** otherwise; no `Host` check; approvals self-grant (C-A2, C-A3, E2). |
| B5 | Agent → filesystem and network | Reads/writes confined to the capsule and managed home; network only to allowed hosts | **No OS enforcement** for interactive agents (policy-only). Only adapter-level settings (Claude `--tools ""`, Codex sandbox flags). |
| B6 | Gateway → upstream MCP | Only approved tools with approved descriptions/schemas; outputs scanned | Default-deny by tool name and outputs scanned, but no manifest pinning and descriptions not scanned (C-M4). |
| B7 | Bundle → verifier | Verification depends only on a key the verifier already trusts | **Doesn't hold.** Bundle supplies its own key (C-P1, E1). |

## 4. Threats

Each threat names the asset, adversary and boundary, the current state, and the roadmap item that addresses it.

### Containment

| ID | Threat | Asset · Adv · Boundary | Current state | Addressed by |
|---|---|---|---|---|
| T-C1 | Agent reads the real repo or `$HOME` secrets through native tools | A1, A2 · ADV1 · B5 | **Mitigated on macOS pending verification (Phase 2.2):** per-session `sandbox-exec` profile denies `$HOME`/repo reads except the session; refuses to launch otherwise. Open on other platforms. | Phase 2.1 native-tool governance; Phase 2.2 macOS sandbox |
| T-C2 | Agent writes outside the capsule (including the real repo one level up) | A1, A6 · ADV1 · B5 | **Mitigated on macOS pending verification (2.2):** writes limited to session/temp/`/dev`, repo explicitly denied; capsule moved out of the repo; Codex mapping fixed (2.1) | Phase 2.1, 2.2 |
| T-C3 | Agent exfiltrates over the network outside the gateway | A2, A7 · ADV1 · B5 | **Open** except where the adapter's own sandbox blocks it (Codex read-only). Phase 2.3 egress broker built (opt-in allowlist proxy, every attempt recorded) but advisory until 2.2 blocks direct connections | Phase 2.2 sandbox + 2.3 egress broker |
| T-C4 | Capsule copy follows symlinks or hardlinks out of the repo | A1, A2 · ADV6 · B5 | Symlinks rejected (tested); hardlinks not considered | Phase 3 red-team |
| T-C5 | Session reports overstate containment (`enforced=True`, "tool access goes through Constraint Native") | trust in all of the above | **Closed for `enforced` and the banner (Phase 1 Task 4).** Per-dimension badge still to come | Phase 1 Task 4; Phase 4.4 badge |

### Keys and proof

| ID | Threat | Asset · Adv · Boundary | Current state | Addressed by |
|---|---|---|---|---|
| T-K1 | Agent obtains the signing key and forges a clean history | A3, A4 · ADV1 · B3 | **Partly mitigated (Phase 1 Tasks 2a, 2b):** nothing the agent launches needs the key any more (runtime-only signer); key values never in agent env/config; key file moved to a 0700 per-user state dir with in-repo keys migrated out; launch refused if the key is reachable through the repo; signing fails closed. Still readable by a same-uid agent without a sandbox; gateway config names the path. | Phase 1 Task 2a, 2b; Phase 2.2 deny read of key location |
| T-K2 | Agent edits SQLite directly (insert, delete or reorder events) | A4 · ADV1 · B2/B5 | **Partly mitigated (Tasks 1, 2a, 2b):** the DB path isn't given to the agent or its MCP process; pinned verification and required `rootHash` catch re-signing and truncation of exported bundles. The DB file is still writable by a same-uid agent until Phase 2.2. | Phase 1 Task 1 (pinned key, required `rootHash`), Task 2b (runtime-only signer); Phase 2.2 deny write to state dir |
| T-K3 | Third party accepts a forged bundle | A4 · ADV5 · B7 | **Open** (E1) | Phase 1 Task 1; Phase 4.6 proof viewer with pinned fingerprint |
| T-K4 | Proof misstates its policy source (decisions labelled with a bundle that wasn't evaluated) | A4, A5 · — · B2 | **Closed (Phase 1 Task 5):** decisions carry the engine that made them; docs softened | Phase 1 Task 5 / Phase 2.5 single policy engine |
| T-K5 | Key rotation used to launder history (switch keys mid-chain) | A3, A4 · ADV1/ADV4 · B4/B7 | **Open**: any chain verifies across arbitrary key changes; API rotation self-approves | Phase 1 Task 1 (reject unannounced key change), item 7 |

### Local API and approvals

| ID | Threat | Asset · Adv · Boundary | Current state | Addressed by |
|---|---|---|---|---|
| T-A1 | Unauthenticated local caller drives the runtime | A3, A5, A6 · ADV4 · B4 | **Closed (Phase 1 item 7):** token always required; dev mode uses a 0600 token file | Phase 1 item 7 |
| T-A2 | DNS-rebinding web page reaches the API | as T-A1 | **Closed (Phase 1 item 7):** loopback-only `Host` check on every request | Phase 1 item 7 |
| T-A3 | API caller self-approves gated actions with `confirm: true` | A3, A5 · ADV4 (and ADV1 if it can reach the API) · B4 | **Partly mitigated:** requires the token now (always enforced); approval semantics still self-grant (docs softened) | Phase 1 item 7 (token everywhere); Phase 4.5 approvals that need a person |
| T-A4 | Agent process reads the API token and calls the API | A3, A5 · ADV1 · B4 | **Partly mitigated:** `CNA_LOCAL_API_TOKEN` is on the agent env denylist (tested); the dev token file in the state dir is readable by a same-uid agent until Phase 2.2 | Phase 1 item 7; Phase 2.2 |

### MCP, plugins and injection

| ID | Threat | Asset · Adv · Boundary | Current state | Addressed by |
|---|---|---|---|---|
| T-M1 | Upstream server changes tools after approval (rug pull) | A7, A6 · ADV2 · B6 | **Closed (Phase 2.5):** descriptor pinned at approval; changes denied and hidden until re-approved | Phase 2.5 manifest pinning |
| T-M2 | Injection via tool **descriptions** | A7 · ADV2 · B6 | **Mitigated (Phase 2.5):** descriptions and schemas scanned; tainted tools never listed or approvable (pattern-based, so bypassable) | Phase 2.5 |
| T-M3 | Injection via tool **outputs** or repo files | A7 · ADV2, ADV6 · B1/B6 | Partly mitigated: pattern scan on gateway output (bypassable); repo files read by native tools unscanned | Phase 3 red-team; Phase 7 research on detection |
| T-M4 | Oversized output exhausts the scanner or context | A7, A6 · ADV2 · B6 | **Closed (Phase 2.5):** upstream stream cut off at 2 MB, tool output capped at 200k chars, both recorded | Phase 2.5 size limits |
| T-P1 | Plugin escapes its sandbox or requests broad authority | A1, A2 · ADV3 · B5 | Mitigated on macOS (strict runner, profile tests); policy-only elsewhere; strict tests skip in CI | Phase 3.6 macOS CI |

### Secrets

| ID | Threat | Asset · Adv · Boundary | Current state | Addressed by |
|---|---|---|---|---|
| T-S1 | Secrets end up in the exported proof (raw `path.json`, raw `stdoutTail`) | A2 · ADV5 (anyone the bundle is shared with) · B7 | **Partly mitigated (Phase 1 Task 6):** agent output redacted before signing; run-trace mirroring still raw (Task 2b note) | Phase 1 Task 6 (redact before signing) |
| T-S2 | Canary detection evaded (agent knows the fixed canary; narrow pattern set) | A2 · ADV1 · B1 | **Partly mitigated (Phase 1 Tasks 2a, 6):** random per-session canary, not in agent env (still in gateway config until 2b); 12 patterns | Phase 1 Task 6 (per-session random canary kept out of agent env, more patterns) |
| T-S3 | Cross-repo state leak via `~/.cna/collective.json` | A4, A7 · — · — | **Closed (Phase 1 Task 6):** stored beside the runtime DB | Phase 1 Task 6 |

## 5. Out of scope (for now)

- Already-running agents not launched by Constraint Native (stated in `SECURITY.md`).
- Root, kernel, hypervisor or physical attackers; a compromised OS, Python, Node or Swift toolchain.
- The model provider seeing prompts and code (inherent to using a hosted model).
- Denial of service with no containment impact.
- Windows; HTTP MCP / OAuth; remote policy servers (roadmap "Out of scope unless approved").
- Linux OS sandboxing until Phase 2.4 is approved. Until then, non-macOS is explicitly **policy-only**.

## 6. Assumptions this model depends on

1. The runtime process itself isn't controlled by the agent. **Currently weak:** the agent and the gateway share the user's uid, and the gateway signs (B2).
2. macOS `sandbox-exec` keeps working for the lifetime of the product. It's deprecated but still functional; verify on each macOS release (Phase 2.2).
3. The Keychain item for A3 can't be read by agent subprocesses. **Unverified**; check its ACL in Phase 1 Task 2a.
4. Users verify bundles against a fingerprint they got out of band (Phase 4.6 makes this the default path).

## 7. Maintenance

Update this file when a phase closes a threat (mark it **Closed** with the commit), discovers a new one, or changes an assumption. The Phase 3 red-team scenarios should cite the `T-…` IDs they exercise.
