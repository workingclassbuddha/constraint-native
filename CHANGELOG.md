# Changelog

All notable changes are listed here. The project is alpha: expect breaking changes between minor versions.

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
