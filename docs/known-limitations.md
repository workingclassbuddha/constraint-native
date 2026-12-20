# Known limitations (0.1.1 alpha)

Constraint Native is alpha software. This page says plainly what it does **not** do yet, so you can decide where it
fits. The detailed boundary model is in [security-boundaries.md](security-boundaries.md). The red-team scorecard
(`npm run runtime:redteam`) checks every item marked RT-… on each run.

## Platforms

| Platform | Status |
|---|---|
| macOS, Apple silicon | Supported. Interactive agents run inside a per-session OS sandbox (`sandbox-exec`). |
| Linux | Policy only. The gateway, policy, redaction and signed proof work, but there is no OS sandbox around the agent process yet, so an agent's own tools can reach anything your user can. |
| Windows | Not supported. |

The [Mac developer preview](protected-pilot.md) uses ad-hoc signing and lacks notarization. Gatekeeper may block the download. The menu bar pilot uses its own selected text snapshot and provider host list for Claude Code and Codex CLI. The CLI and Advanced launch defaults below are separate.

## Network

- **Network is open by default for CLI and Advanced launches.** Unless you use `--offline`, `--allow-host` or set `CNA_EGRESS_ALLOW`, an agent process can connect to any host
  (RT-N4). With an allowlist on macOS, direct connections are denied and only listed hosts are reachable through a
  per-session proxy. Linux rejects `--offline` and `--allow-host`. With `CNA_EGRESS_ALLOW` alone on Linux,
  the proxy is advisory and a process can ignore it.
- The pilot records proxy destination metadata. Encrypted provider traffic is not inspected.

## Workspace and temporary files

- Interactive sessions leave `.env` and `.env.*` out of the copy by default. This is a filename filter. It cannot
  find credentials in other files or remove copies from earlier sessions. Headless runs use the existing copy policy.
- If you opt in to copying environment files, they remain in the saved workspace after the process exits.
- The macOS profile restricts standard shared temp directories (RT-R6). Tools that hardcode `/tmp` may fail.
  The agent gets a private `TMPDIR`. Cleanup runs on normal shutdown and handled launch failures. Abruptly
  terminating the runtime may leave temporary files in the session folder.
- Offline mode blocks network connections to providers, including local HTTP model servers. It is useful for
  programs that can run entirely on the machine. It does not disconnect the rest of the Mac.

## What the signed record does not contain

The proof is complete for what passes through the runtime, and silent about what the OS stops on its own:

- **OS sandbox denials** (a blocked file read, write or connection) are blocked but not recorded. 20 of the 34 macOS
  red-team attacks are "blocked, not recorded" for this or a similar reason, including attacks refused before the
  agent starts, such as a hard link planted in the repo (RT-W5).
- **Agents' built-in tools** that aren't routed through the gateway. Claude Code launches with them disabled; Codex
  and Hermes don't (Codex's own sandbox is read-only for writes but doesn't confine reads; what Hermes's built-in tools
  can do with empty toolsets isn't documented, so it's recorded as unknown).
- Things prevented before launch (withheld environment variables, hidden MCP tools) and rejected local API requests.
- A standalone record or v1 seal verifies only the event record. Verify a full v2 bundle to check the other
  exported files and look at `verifiedFiles` for the exact scope.
- A proof is complete only as of its export: its signed seal shows nothing was removed from the end and the status
  and times weren't edited, but it can't stop the holder of the signing key from exporting less or re-signing.

## Policy and approvals

- **The local API token is the security boundary, not the approval queue.** Anything holding the token can create
  and approve a request in the same call (`confirm: true`). Approvals that only a person can grant are planned.
- Prompt-injection and secret detection are pattern-based. They catch the common cases and can be bypassed.
- Policy bundles' explicit deny rules apply to live gateway calls; a bundle's default decision does not, and plugin
  calls don't consult bundles yet.
- MCP support is local stdio only. HTTP MCP and OAuth are out of scope for now.

## Scope

- Full containment applies only to agents launched by Constraint Native. Apps that are already running can only be
  observed.
- OpenClaw starts as a gateway-mediated adapter; containing it fully needs an explicit launch command.
- On policy-only sessions (Linux, or `--allow-unsandboxed`), a hostile agent running as your user could read the
  signing key. For those sessions the proof shows what the runtime recorded, not proof that nothing was tampered with.

Found something that isn't listed here? See [SECURITY.md](../SECURITY.md) for how to report it privately.
