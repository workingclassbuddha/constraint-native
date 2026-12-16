# Release Checklist (alpha)

The Constraint Native alpha is a local-first release for the Agent Firewall, MCP Gateway, Proof Recorder, and Safety Kernel.

## Release Gate

Run the full release gate from the repository root:

```bash
npm run release:check
```

The gate runs the strict runner build, web tests/build, runtime tests, runtime doctor, deterministic gauntlet, macOS tests, a strict runner sandbox probe, a proof export/verify smoke, and macOS app packaging.

For packaging plus notarization or dry-run notarization:

```bash
npm run package:acceptance
```

## Release candidate (macOS)

```bash
CNA_VERSION=0.1.0 CNA_BUILD_NUMBER=<n> ./scripts/release_candidate.sh
```

Builds `dist/ConstraintNative-<version>-b<n>-<commit>-macos.zip`, its `.sha256`, and a `.release.txt` with the codesign and Gatekeeper (`spctl`) verdict for the exact app in the zip. It refuses a dirty tree. With `CNA_DEVELOPER_ID_APPLICATION` and `CNA_NOTARY_PROFILE` set it signs with Developer ID, notarizes and staples; without them the build is ad-hoc signed and Gatekeeper rejects it (expected for pilot builds). Installing and checking a candidate: [release/macos-pilot-install.md](release/macos-pilot-install.md).

An installed app does not run from its bundle: it copies its runtime to `~/Library/Application Support/ConstraintNative Runtime` and needs that folder's `.venv`, created once by `Contents/Resources/install-runtime.sh` (Python 3.11+, pinned `services/runtime/requirements-runtime.lock`).

## Packaged runtime dependency gate

The app installer uses the bundled `services/runtime/requirements-runtime.lock`, not the test checkout's editable
install. When changing a runtime dependency, update the lock too. Pins must satisfy `pyproject.toml` and include
every transitive dependency. The installer uses only the listed wheels and runs `pip check` before reporting success.

To run the same checks as CI in a development environment (Python 3.11+, with `packaging` and `pip-audit` installed):

```bash
python -m unittest discover -s scripts/tests
python scripts/check_runtime_lock.py
python scripts/smoke_installed_runtime.py
pip-audit --disable-pip --no-deps -r services/runtime/requirements-runtime.lock
```

The smoke installs the lock in a fresh venv, compares installed versions with the pins, then exports and verifies
a signed fixture using a fingerprint captured independently. It does not launch an agent or contact a model.
macOS CI additionally builds the actual app, archives and re-extracts it, and runs its bundled installer
and staged CLI in a disposable home. To rerun against a re-extracted candidate:

```bash
python scripts/smoke_installed_runtime.py --app "/path/to/extracted/Constraint Native.app"
```

This tests the packaged runtime; it is not notarization, Gatekeeper approval, or first-run testing in the GUI.
Before shipping a signed download, assess the actual signed artifact and complete the pilot install on a fresh
Mac account without overriding Gatekeeper.

## First Run

The native app launches the runtime on loopback and sends a per-launch `X-CNA-Token`. The first-run flow shows runtime protection, trust key status, strict runner status, sandbox read-containment mode, selected policy preset, managed profile readiness, proof replay, and proof export verification.

Sandbox read containment is reported as:

- `strict`: a bundled `strict-native-json` workflow launched through `ConstraintNativeStrictRunner` without broad compatibility read grants.
- `compatibility`: write/network containment is enforced, but a Python/MCP compatibility adapter required explicit approval and a broad `file-read-data` compatibility grant.
- `policy-only`: `sandbox-exec` is unavailable or disabled, so broker policy is the enforcement boundary.

Probe the host sandbox behavior:

```bash
./scripts/cna_python.sh -m runtime.cli sandbox probe
./scripts/cna_python.sh -m runtime.cli sandbox probe --strict-runner
```

## Demo Flow

First, use the [no-account proof walkthrough](first-proof.md) to verify two fictional policy decisions with the actual CLI. This does not test sandboxing or provider access. Run this before live or app smoke checks, not in place of them.

```bash
npm run demo:hermes-firewall
./scripts/cna_python.sh -m runtime.cli report proof <pathKey> --out .cna/reports
./scripts/cna_python.sh -m runtime.cli verify proof .cna/reports/<pathKey>
```

The exported `path.json` is the canonical signed path. If redaction is needed, `path.redacted.json` is a separate display artifact so the canonical path remains verifier-ready.

## Security Boundaries

The public boundary model now lives in [security-boundaries.md](security-boundaries.md). In short: the local API always requires a token and a loopback Host; MCP upstream tools are default-denied; strict, compatibility, and policy-only containment must be labeled honestly; and new proof paths use Ed25519 while legacy HMAC history remains readable but not publicly verifiable.

## Known Limitations

- `npm run runtime:dev` now requires a token too (a private token file in the state dir); approvals can still be self-resolved by any token holder (`confirm: true`).
- Managed-agent and Python/MCP plugin sandbox reports may show `compatibility` read containment because those paths still need compatibility adapters. The UI and proof path must not describe those runs as strict read containment.
- Live provider and live Hermes runs remain behind explicit environment gates.
- Pilot builds are not notarized; the runtime needs an external Python 3.11+; the runtime port is fixed at 8765.
- Network is open for agent sessions unless `CNA_EGRESS_ALLOW` is set, and OS sandbox denials are not in the proof. See [security-boundaries.md](security-boundaries.md#what-the-proof-records).
