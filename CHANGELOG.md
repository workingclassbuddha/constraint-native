# Changelog

All notable changes are listed here. The project is alpha: expect breaking changes between minor versions.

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
