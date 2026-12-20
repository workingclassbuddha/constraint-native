# Protected sessions on Mac

This is an engineering pilot for one person using Claude Code on an Apple silicon Mac running macOS 14 or newer. Use a disposable local project until the release checks below pass. The pilot requires an Anthropic API key and uses the provider's API billing.

## Try a protected session

1. Open Constraint Native. Connect Claude Code and save your Anthropic API key in Keychain. The first launch may prompt for Keychain access and permission to control Terminal.
2. Choose a project. Use **Select files or folders** to narrow access, or **Exclude** to keep a folder private. Selecting a folder includes future eligible files. Exclusions always win.
3. Choose **Review changes** for drafts, **Read only** for analysis or **Custom** for individual permissions and destination hostnames. Preview the list before saving. The app keeps one active profile on this Mac.
4. Choose **Start protected session** in the window or menu bar. In Terminal try “Use project_files and project_read to inspect README.md. Propose a clearer introduction.” Claude can ask for permission to use its MCP tools. Quit Claude normally to finish.
5. Open the receipt. Compare drafts, select the ones to apply and check the review ID against the Mac confirmation dialog. Unselected drafts are discarded when you apply a batch. To keep all originals unchanged, choose **Discard all**.

If your project changed during the session, start a fresh session. A conflict found during the initial batch check prevents the entire batch. Changes are then saved one file at a time, with a second content check and backups. A concurrent writer, disk error or crash can interrupt a batch. Check the **Changes applied** list, the originals and the backups folder before retrying. Changes replace files and preserve standard permission bits. Do not use files that rely on extended attributes, ACLs, resource forks or special filesystem metadata.

## What is protected

- The agent starts in an empty directory. Only the trusted broker holds the selected text snapshot. Project tools list files, read text and propose replacements or new files in existing selected directories. Delete, rename, command execution and upstream tools are unavailable. The snapshot limits are 2,000 entries, 16 MiB total and 256 KiB per file. Text must be UTF-8. Hidden names, links, common build artifacts, detected secrets and suspicious content are excluded. Detection is heuristic. Keep sensitive data out of the selection.
- The process must launch under the macOS sandbox with a network proxy restricted by hostname. By default the only provider hostname is `api.anthropic.com`. Approved destinations can receive project data. The proxy records CONNECT metadata without inspecting encrypted traffic. The provider credential is available to Claude itself.
- The app signs the session record and automatically verifies the exported evidence. A receipt covers gateway requests and recorded proxy activity. It does not establish what the model thought, include the contents of provider traffic, or capture every OS denial. The signed record of changes identifies file contents by hash. Review text and backups stay outside the exported evidence. Usernames, paths and hostnames can still be private.
- Only the menu bar and home window start this workflow. Advanced tools, legacy profiles and ordinary Terminal launches use separate settings. This is local protection against agent actions. The Mac owner controls the software, signing key and local data. There is no remote administrator or fleet enforcement.
- A recording failure stops further broker calls and ends the process. Abrupt exits can leave an incomplete entry without verifiable evidence. Never treat an incomplete, missing or failed receipt as an all-clear.

## Storage and recovery

The active profile, receipt bundles, private review material and backups live in `~/Library/Application Support/ConstraintNative/protected`. Each session has a separate directory. Export a receipt from the app to retain its signed bundle independently. Save a copy of any backups you want to keep. The app removes expired session directories during history refresh, using the **current** retention setting (90 days by default) from the most recent status change. Shortening retention applies to past sessions too. Exported copies are unaffected.

If the app reports a failure, check the receipt and the project's contents. A recoverable original is saved under `<session>/backups/<relative path>` before each replacement. Stop work on that file, compare both versions and restore the backup manually if appropriate. An interrupted session may leave temporary runtime files in the separate private sessions directory. The Mac Keychain stores the saved API key. Reopen Permissions and choose Back to replace or remove it.

## Build and release gates

Use the development setup in the README and run `npm run macos:run` for a local build. For a self-contained build on Apple silicon, install uv on the build Mac and run

```sh
CNA_EMBED_PYTHON=1 ./scripts/package_macos.sh
```

The builder uses a relocatable CPython 3.12.14 and the pinned runtime wheels. Development packaging remains available without embedding Python. For distribution set the Developer ID Application and Installer identities in `CNA_DEVELOPER_ID_APPLICATION` and `CNA_DEVELOPER_ID_INSTALLER`, and set `CNA_NOTARY_PROFILE` to a notarytool Keychain profile. Run `./scripts/pilot_installer.sh` from a clean commit. It signs nested binaries, notarizes the app and package, staples the tickets and checks Gatekeeper.

Before distribution, run the runtime and Swift suites on a real Mac. Install the signed package on a fresh Mac without Python or development tools. Confirm Keychain prompts, Terminal authorization, startup at login, and menu-bar operation with the window closed. Exercise a real Claude session with sample data. Check selected reads, blocked files, denied destinations, review, conflict handling, backups, discard, receipt export, independent verification and interruption recovery. Do not release if the sandbox, provider proxy, or broker fails these checks.
