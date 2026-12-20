# Protected sessions on Mac

Use this preview on an Apple silicon Mac running macOS 14 or newer. Start with the offline demo. Use disposable data for agent sessions until the release checks below pass.

## Get the Mac preview

1. Sign in to GitHub. Open [Launch checks](https://github.com/workingclassbuddha/constraint-native/actions/workflows/launch-checks.yml) and select a successful run for the pilot branch or a trusted commit containing the pilot.
2. Under **Artifacts**, download **Constraint-Native-Preview-arm64**. GitHub keeps each build for 14 days. The ZIP includes a disk image and its SHA-256 checksum.
3. Unzip it, open the DMG and drag **Constraint Native** to **Applications**. The app includes Python and the runtime. Agent CLIs are separate.

This engineering preview uses ad-hoc signing and has no Apple notarization. Gatekeeper may block it. Leave security settings in place. Developers can build locally using the instructions below. Managed deployments should wait for an approved, notarized package.

## Try it without credentials

Choose **Try deletion demo** on the home screen or in setup. A simulated agent requests deletion of an entire sample project. The app runs the request through the project broker, checks the names and contents of all six disposable files, then signs and verifies a receipt. Find **Spring catalogue** in history to inspect or export it. The demo runs locally without accessing your project, contacting a provider, or launching an agent. It exercises the broker decision directly and does not test the OS sandbox or network transport.

### Verify the video receipt

[Watch the 30-second animation](assets/videos/deletion-demo.mp4) or [download its signed evidence](assets/videos/deletion-receipt.zip). The animation uses a recorded demo run. Each new run has its own ID and uses your local signing key.

From the repository root after [installing the CLI](../README.md#quickstart), run the following for the included sample.

```sh
sample="$(mktemp -d)"
unzip -q docs/assets/videos/deletion-receipt.zip -d "$sample"
.venv/bin/python -m runtime.cli verify proof "$sample/receipt" --fingerprint 5889589f61d47998
```

Check for `valid`, `complete` and `keyPinned` all set to true and four checked events. In `receipt/path.json`, the second event denies `project_delete` and the third records matching inventory hashes. The fingerprint identifies the key used for this sample. For a real review, obtain the expected fingerprint independently from the operator you trust.

## Try a protected session

Install [Claude Code](https://code.claude.com/docs/en/setup) or [Codex CLI](https://developers.openai.com/codex/cli/). Each uses the provider's API billing. A subscription login alone will not work.

1. Open **Set up protection**. Choose Claude Code with an Anthropic API key or Codex CLI with an OpenAI API key. Each provider has a separate Keychain entry. The first launch may prompt for Keychain access and permission to control Terminal.
2. Choose a project. Use **Select files or folders** to narrow access, or **Exclude** to keep a folder private. Selecting a folder includes future eligible files. Exclusions always win.
3. Choose **Review changes** for drafts, **Read only** for analysis or **Custom** for individual permissions and destination hostnames. Preview the list before saving. The app keeps one active profile on this Mac.
4. Choose **Start protected session** in the window or menu bar. In Terminal try “Use project_files and project_read to inspect README.md. Propose a clearer introduction.” Your agent may request permission to use its MCP tools. Quit the agent normally to finish.
5. Open the receipt. Compare drafts, select the ones to apply and check the review ID against the Mac confirmation dialog. Unselected drafts are discarded when you apply a batch. To keep all originals unchanged, choose **Discard all**.

If your project changed during the session, start a fresh session. A conflict found during the initial batch check prevents the entire batch. Changes are then saved one file at a time, with a second content check and backups. A concurrent writer, disk error or crash can interrupt a batch. Check the **Changes applied** list, the originals and the backups folder before retrying. Changes replace files and preserve standard permission bits. Do not use files that rely on extended attributes, ACLs, resource forks or special filesystem metadata.

## What is protected

- The agent starts in an empty directory. Only the trusted broker holds the selected text snapshot. Project tools list files, read text and propose replacements or new files in existing selected directories. Delete, rename, command execution and upstream tools are unavailable. The snapshot limits are 2,000 entries, 16 MiB total and 256 KiB per file. Text must be UTF-8. Hidden names, links, common build artifacts, detected secrets and suspicious content are excluded. Detection is heuristic. Keep sensitive data out of the selection.
- The process must launch under the macOS sandbox with a network proxy restricted by hostname. The default hostname is `api.anthropic.com` for Claude Code or `api.openai.com` for Codex CLI. Switching agents resets the host list to that provider’s default. Approved destinations can receive project data. The proxy records CONNECT metadata without inspecting encrypted traffic. The provider credential is available to the selected agent.
- The app signs the session record and automatically verifies the exported evidence. A receipt covers gateway requests and recorded proxy activity. It does not establish what the model thought, include the contents of provider traffic, or capture every OS denial. The signed record of changes identifies file contents by hash. Review text and backups stay outside the exported evidence. Usernames, paths and hostnames can still be private.
- Only the menu bar and home window start this workflow. Advanced tools, legacy profiles and ordinary Terminal launches use separate settings. This is local protection against agent actions. The Mac owner controls the software, signing key and local data. There is no remote administrator or fleet enforcement.
- A recording failure stops further broker calls and ends the process. Abrupt exits can leave an incomplete entry without verifiable evidence. Never treat an incomplete, missing or failed receipt as an all-clear.

## Storage and recovery

The active profile, receipt bundles, private review material and backups live in `~/Library/Application Support/ConstraintNative/protected`. Each session has a separate directory. Export a receipt from the app to retain its signed bundle independently. Save a copy of any backups you want to keep. The app removes expired session directories during history refresh, using the **current** retention setting (90 days by default) from the most recent status change. Shortening retention applies to past sessions too. Exported copies are unaffected.

If the app reports a failure, check the receipt and the project's contents. A recoverable original is saved under `<session>/backups/<relative path>` before each replacement. Stop work on that file, compare both versions and restore the backup manually if appropriate. An interrupted session may leave temporary runtime files in the separate private sessions directory. The Mac Keychain stores the saved API key. Reopen Permissions and select the agent to replace or remove its key.

## Build and release gates

Use the development setup in the README and run `npm run macos:run` for a local build. To reproduce the preview DMG, install uv on the build Mac and run `./scripts/pilot_preview.sh`. To build just the self-contained app, run

```sh
CNA_EMBED_PYTHON=1 ./scripts/package_macos.sh
```

The builder uses a relocatable CPython 3.12.14 and the pinned runtime wheels. Development packaging remains available without embedding Python. For distribution set the Developer ID Application and Installer identities in `CNA_DEVELOPER_ID_APPLICATION` and `CNA_DEVELOPER_ID_INSTALLER`, and set `CNA_NOTARY_PROFILE` to a notarytool Keychain profile. Run `./scripts/pilot_installer.sh` from a clean commit. It signs nested binaries, notarizes the app and package, staples the tickets and checks Gatekeeper.

Before distribution, run the runtime and Swift suites on a real Mac. Install the signed package on a fresh Mac without Python or development tools. Confirm Keychain prompts, Terminal authorization, startup at login, and menu-bar operation with the window closed. Exercise live Claude Code and Codex CLI sessions with sample data and each provider's API key. Check selected reads, blocked files, denied destinations, review, conflict handling, backups, discard, receipt export, independent verification and interruption recovery. Do not release if the sandbox, provider proxy, or broker fails these checks.
