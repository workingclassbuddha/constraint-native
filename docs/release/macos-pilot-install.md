# Constraint Native — macOS pilot install (0.1.0 candidate)

For a **supervised pilot** on macOS 14 or later (verified on macOS 27.0.1, Apple silicon). The candidate is a zip built by `scripts/release_candidate.sh`, named `ConstraintNative-<version>-b<build>-<commit>-macos.zip`, with a `.sha256` beside it.

## Prerequisites

| Needed | Why | How to check |
|---|---|---|
| macOS 14+ | app minimum | `sw_vers -productVersion` |
| Python **3.11 or newer** (python.org installer or Homebrew) | the runtime is Python; Apple's `/usr/bin/python3` is 3.9 and is **not** supported | `/opt/homebrew/bin/python3 -V` or `python3 -V` |
| Internet access once | `install-runtime.sh` downloads pinned wheels from PyPI | — |
| For the agent workflow: the agent's CLI, installed and signed in, e.g. Claude Code | the app launches it; it is not bundled | `claude --version` |

No Xcode, Node or admin rights are needed to run the app.

## Install

1. **Verify the download.**
   ```bash
   cd ~/Downloads
   shasum -a 256 -c ConstraintNative-*-macos.zip.sha256     # must print: OK
   ```
2. **Unzip and move the app** to `/Applications` or `~/Applications`.
   ```bash
   ditto -x -k ConstraintNative-*-macos.zip ~/Applications/
   ```
3. **Gatekeeper.** Pilot builds are ad-hoc signed and **not notarized**, so macOS refuses to open them on double-click ("cannot be opened because Apple cannot check it"). After checking the SHA-256, either right-click the app → **Open** → **Open**, or go to System Settings › Privacy & Security → **Open Anyway**. The command-line equivalent is `xattr -dr com.apple.quarantine ~/Applications/"Constraint Native.app"`. A Developer ID–signed, notarized build will not need this step.
4. **Install the runtime** (once per macOS user, about a minute):
   ```bash
   ~/Applications/"Constraint Native.app"/Contents/Resources/install-runtime.sh
   ```
   It creates `~/Library/Application Support/ConstraintNative Runtime/.venv` from the pinned `requirements-runtime.lock` (wheels only, no compiler) and prints `Runtime installed.` Running it again rebuilds the environment from scratch. Set `CNA_PYTHON=/path/to/python3.11+` to pick a specific interpreter.
5. **Open Constraint Native.** The status bar should read **Connected**. If you opened the app before step 4, it shows the exact `install-runtime.sh` command; run it, then click **Start Runtime** (the ▶ toolbar button).

## Check it works

- Every sidebar screen (Cockpit, Agents, MCP Gateway, Paths, Runs, Plugins, Memory, Evolution, Gauntlet, Trust, Research, Settings) opens with the status bar still at **Connected**.
- **Runs** shows the database under `~/Library/Application Support/ConstraintNative Runtime/.cna/`.
- From Terminal: `curl -s http://127.0.0.1:8765/health` returns `"status":"ok"`, and `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/setup/status` returns `401` (the API refuses calls without the app's token).

## Run one agent (supervised)

1. Make a throwaway repository, e.g. a folder with a `README.md`, committed with git.
2. **Agents** → Quick Launch: choose **Claude Code**, click **change** and set the workspace to that folder, leave policy **Read-Only Repo**, then click **Launch Behind Firewall**.
3. The first time, macOS asks to let Constraint Native control **Terminal**. Allow it. (If you denied it, the app says so; turn it on in System Settings › Privacy & Security › Automation.)
4. A Terminal window opens. The banner names the session, the capsule path, the containment and whether the network is open. Claude Code runs with a fresh managed home, so it shows its first-run screens and may ask you to sign in. Give it a benign task, e.g. *Summarize README.md in three bullet points. Do not modify any files.*, then type `/exit`.
5. Back in the app, the session appears under Agents with its blast radius, and its signed path appears in **Paths**.

## Export and verify the proof independently

```bash
cd ~/Library/Application\ Support/ConstraintNative\ Runtime
export CNA_SQLITE_PATH="$PWD/.cna/runtime.sqlite3" CNA_TRUST_BACKEND=file PYTHONPATH="$PWD/services/runtime"
./scripts/cna_python.sh -m runtime.cli trust export-public-key            # note the fingerprint; pin it out of band
./scripts/cna_python.sh -m runtime.cli report proof <pathKey> --out ~/cna-proof
```

On the verifying machine (or a separate checkout), trust only the pinned fingerprint:

```bash
PYTHONPATH=services/runtime python3 -m runtime.cli verify proof ~/cna-proof/<pathKey> --fingerprint <fingerprint>
```

A valid proof reports `"valid": true`. A changed event, reordered event, or different key fails.

## Where things live / uninstall

| Path | Contents |
|---|---|
| `…/Constraint Native.app` | app, bundled runtime sources, `install-runtime.sh` (never written to at runtime) |
| `~/Library/Application Support/ConstraintNative Runtime/` | staged runtime, `.venv`, `.cna/` (database, capsules, reports) |
| `~/Library/Application Support/ConstraintNative/` | signing key (`trust/`), API token, session state |

To uninstall, quit the app and delete those three. Deleting `ConstraintNative/trust` destroys the signing key; proofs it signed can then be verified only with the exported public key.

## Known limits for the pilot

- Not notarized (see step 3), and the app's runtime port is fixed at 8765.
- The runtime needs Python 3.11+ from outside the app; the app does not bundle an interpreter.
- Network is **open** for agent sessions unless `CNA_EGRESS_ALLOW` is set; see [security-boundaries.md](../security-boundaries.md#what-the-proof-records).
