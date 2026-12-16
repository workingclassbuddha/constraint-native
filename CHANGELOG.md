# Changelog

All notable changes are listed here. The project is alpha: expect breaking changes between minor versions.

## Unreleased

### Proof walkthrough

- `constraint-native demo first-proof` gives new users a signed receipt from two fictional decisions, without an agent or provider.
- Proof reports distinguish stored event-chain status from verification of the exported bundle.

### Launching

- Interactive workspace copies omit `.env`, `.env.*` and linked aliases by default. Use `--include-env-files` or the one-launch checkbox in Quick Launch to include them. The preview and signed launch event report exclusion counts.
- Offline mode on macOS blocks agent network access and disables upstream MCP tools for that session. Choose **Offline** in Quick Launch or pass `--offline`.
- Linked CLI launches resolve relative workspaces from the caller’s folder. The macOS sandbox protects both the original project and the runtime installation.
- `launch --preview` checks the project, counts files and links, flags environment files and displays planned network access without starting the agent.
- Quick Launch and the CLI support exact per-session hosts. `--allow-host` requires macOS enforcement and respects any existing environment restrictions.
- Attached sessions end with signed gateway counts, the workspace copy location and inspection commands. Quick Launch recognises fractional timestamps from the runtime.
- `launch` checks the workspace, and the API key for online Claude Code sessions, before it creates a session, approval or
  workspace copy. A missing `ANTHROPIC_API_KEY` used to start a Claude session that couldn't sign in.
- Launch errors are plain messages on stderr; `--json` keeps the JSON output for scripts. A mistyped agent name
  suggests the closest one (`claud` → `claude`) and lists the agents you can launch.
- A missing agent program says how to install it or point at it.

### Security

- Interactive agents get private temporary storage. The macOS sandbox restricts shared temporary files (RT-R6). The macOS scorecard now has 13 blocked and recorded, 20 blocked without a record and one known gap, open network access by default (RT-N4).
- Gateway reads and searches check the requested path against explicit policy denials before opening files. Both use the same workspace boundary when following internal symlinks.
- New proof bundles authenticate the report, summary, policy and key file alongside the sealed path. Verification reports its scope in `verifiedFiles`. Older sealed records remain readable.
- After exclusions, the workspace copy keeps internal symlinks such as `AGENTS.md -> CLAUDE.md`. External symlinks and unaccounted hard links prevent launch (RT-W5).
- The copy is planned in one pass and copied in another, instead of rescanning every folder's subtree. A file
  swapped, turned into a symlink or replaced by a pipe mid-copy is refused.
- Each copied file is closed once. The old code could close another thread's file by mistake.

- The packaged macOS runtime now uses the same Cryptography version range as the source install. CI audits the
  exact runtime lock and checks that a fresh install from an extracted app bundle can verify a signed fixture.

## 0.1.1 (alpha), 2026-12-10

### Security

- **Proofs can show they are complete.** In 0.1.0 a proof's events could be cut off the end: dropping the last
  events and recomputing the unsigned root hashes left a valid, key-pinned chain. Each export now signs a seal over
  the event count, root hash, last signature, run status and timestamps. `verify proof` rejects a proof file without
  a seal and reports `complete: true` for a sealed one. Proofs exported by 0.1.0 have no seal and must be
  re-exported. Thanks to an independent review for the report.
- An agent session's proof now takes its status and times from the session, so a proof exported mid-session says
  `RUNNING` instead of `COMPLETED`.
- Dependencies: `cryptography` 50 or later (fixes known vulnerabilities in 46.x); web tooling moved to vite 8 and
  vitest 5 (`npm audit` reports none). The CI audit job now fails on known vulnerabilities in the runtime's Python
  dependencies and high or critical ones in production npm dependencies.

## 0.1.0 (alpha), 2026-12-10

First public release.

- `constraint-native launch claude | codex | hermes`: protected terminal sessions in a workspace capsule, with a
  managed agent config and MCP routed through a per-session broker.
- macOS agent sandbox (`sandbox-exec`): denies the home folder, the real repo, the signing key and the API token;
  a launch is refused if the sandbox can't be applied. Linux runs policy-only.
- Policy gateway: signed policy bundles, capability grants, MCP tool policies, deny-wins precedence, pinned MCP
  tool descriptors.
- Signed proof: Ed25519 chained path events; `cna verify proof` trusts only pinned keys.
- Red-team suite (`npm run runtime:redteam`): 34 attacks; 13 blocked and recorded, 18 blocked by the OS but not
  recorded, 3 known gaps.
- Native SwiftUI app for macOS (build from source), FastAPI runtime sidecar, CLI, web reference UI.

Known limitations: [docs/known-limitations.md](docs/known-limitations.md).
