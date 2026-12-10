# Design note — Phase 2.2: an OS sandbox around the whole agent process (macOS)

**Status:** proposal, awaiting review (roadmap 🛑). Not implemented. Sections marked **⏳ Mac** depend on results from the macOS verification run (`verify_mac.sh` + the Claude Code prompt) and will be revised when they arrive.
**Author:** Claude, Phase 2, 2026-11-26 · **Branch:** `roadmap/phase-2-containment`
**Threats:** T-C1 (reads), T-C2 (writes), T-C3 (network), T-K1/T-K2 (key and DB), T-A4 (API token) · **Claims:** C-W1, C-W8, C-P5, the "unrestricted" cells in the per-agent table

---

## 1. Problem

Interactive agents run with **no OS sandbox** (policy-only). What stands between them and your machine today:

| Agent | Today |
|---|---|
| Claude Code | Contained by its own flags: `--tools ""`, so no built-in tools (verified via `--help`). |
| Codex | Its own `read-only` Seatbelt sandbox blocks writes and command network, but **not reads**. Its shell can read `~/.ssh`, the real repo, the trust key. |
| Hermes | Unverified. |
| Anything else | Ungoverned. |

Tasks 2a and 2b removed every *legitimate* reason for the agent's process tree to touch the signing key, proof DB, canaries or API token. This phase makes that *enforced*.

## 2. Why not reuse the plugin profile shape

Plugin profiles (`sandbox.py`) start from `(deny default)` and allow specific paths. That works for the compiled strict runner, but Python plugins already need the broad `(allow file-read-data)` "compatibility" grant to start. That grant **removes read containment entirely**. Agent CLIs are bigger and messier (Node + `node_modules`, Rust binaries, Python venvs, shell tools, Xcode toolchains), so a deny-default agent profile would either break or end up with the same broad grant.

## 3. Proposed profile shape: allow broadly, deny what matters

```
(version 1)
(allow default)

; --- reads: deny the user's home, then re-allow only what the agent needs -----------------
(deny file-read* (subpath "$HOME"))
(allow file-read* (subpath "<capsule>"))              ; the agent's working copy
(allow file-read* (subpath "<managed home>"))         ; generated HOME / CODEX_HOME / HERMES_HOME
(allow file-read* (subpath "<agent install prefix>")) ; e.g. resolved realpath of `claude`, its node + node_modules
(allow file-read* (literal "$HOME"))                  ; directory entry only (some tools stat $HOME)
; explicit re-denies (in case an allow above is broader than intended)
(deny file-read* (subpath "<state dir>"))             ; trust key, API token, broker sockets dir listing
(deny file-read* (subpath "<repo>/.cna") (require-not (subpath "<capsule>")) ...)  ; ⏳ exact SBPL combinator to verify
(deny file-read* (subpath "$HOME/Library/Keychains"))

; --- writes: capsule, managed home, temp only ----------------------------------------------
(deny file-write*)
(allow file-write* (subpath "<capsule>") (subpath "<managed home>") (subpath "/private/tmp") (subpath "/private/var/folders"))
(allow file-write* (literal "/dev/null") (literal "/dev/tty") (regex #"^/dev/ttys[0-9]+$"))  ; PTY

; --- network: nothing direct ---------------------------------------------------------------
(deny network*)
(allow network-outbound (remote unix-socket (path-literal "<broker socket>")))   ; form probed at runtime (Task 2b)
(allow network-outbound (remote ip "localhost:<egress proxy port>"))             ; ⏳ syntax to verify
```

Rationale:

- **`(allow default)` + targeted denies** keeps system frameworks, toolchains and `/usr` working without enumerating them. What gets denied is exactly the threat-model assets: `$HOME` (A2), the state dir with the key and token (A3), the real repo outside the capsule (A1), Keychains, and direct network (A6/A7).
- In SBPL **later rules win**, so specific re-allows follow the broad deny.
- **Network:** the agent reaches only its MCP broker (Unix socket) and the per-session egress proxy (Phase 2.3). The proxy's allowlist then decides which hosts are reachable, and its records become **enforced** rather than advisory. The model provider host (e.g. `api.anthropic.com`) goes through the proxy like everything else.

What this does *not* cover: other users' files, `/Volumes`, `/etc`, and secrets kept outside `$HOME`. These are listed as residual risk; Phase 3's red-team suite measures them.

## 4. Per-adapter specifics

| Adapter | Needs | Approach | Open question |
|---|---|---|---|
| Claude Code | install prefix (node + package), `ANTHROPIC_API_KEY` in env (`--bare`), proxy to the API host | Profile as above; add the API key to the agent env (it's the agent's own credential) | ⏳ Mac: does `--bare` work from the scrubbed env plus the key? Which hosts does it contact? |
| Codex | binary, `CODEX_HOME` with auth copied in (like Hermes today), proxy to its API host(s) | Profile as above | ⏳ Mac: **does Codex's own `sandbox-exec` work inside ours?** (`sbx_nested`, `sbx_codex_nested`). If not: run Codex with its sandbox off (`danger-full-access`) **inside** ours, which is at least as strict for writes and network and adds read containment. |
| Hermes | Python venv, `HERMES_HOME` with auth copied, proxy | Profile as above | ⏳ Mac: what `--yolo` enables; whether empty toolsets disable terminal/file/web |
| Other processes | — | Same profile; containment record says so | — |

`containment` on each session (Phase 2.1) becomes the source of truth: `osSandbox: macos-sandbox` and `fsRead: capsule-and-system`, with the profile digest recorded in the launch event and `basis` naming the profile version.

## 5. Failure behaviour

- If `sandbox-exec` is missing or the profile fails to parse, the launch is **refused** unless the user explicitly chooses policy-only for that session (`--allow-unsandboxed`). That choice is recorded in the session and shown in the UI badge. No silent fallback.
- PTY and TTY: interactive agents need `/dev/tty*` read/write; included above. ⏳ Mac: confirm `script`/PTY behaviour under the profile.
- Profile is generated per session (paths differ) and its SHA-256 recorded in the signed launch event, as plugin runs already do.

## 6. Linux (stretch, Phase 2.4)

Same semantics with `bubblewrap` (bind-mount capsule + managed home read-write, system read-only, tmpfs over `$HOME`, `--unshare-net` plus a socket into the proxy) and/or Landlock. Separate design note if approved; non-macOS stays explicitly policy-only until then.

## 7. Decisions I need from you

1. **Profile shape:** allow-default plus targeted denies (recommended, pragmatic, works with agent toolchains), or deny-default (stricter on paper, but likely needs the broad read grant, which defeats it)?
2. **Unsandboxed fallback:** refuse by default and require an explicit per-session `--allow-unsandboxed` (recommended), or warn and continue?
3. **Codex nesting:** if nested sandboxes fail, run Codex's own sandbox off inside ours (recommended, conditional on the Mac result), or keep Codex outside our sandbox?
4. **Capsule location:** keep capsules under `<repo>/.cna` and rely on precise SBPL allow/deny ordering, or move capsules, managed homes and the DB to `<state dir>/repos/<hash>/` so the profile is just "deny `$HOME`, allow the state-dir session folder" (recommended; simpler profile, and fixes the `cd ../..` problem regardless)?
5. **Model API hosts:** require users to set `CNA_EGRESS_ALLOW` (no guessing; current behaviour), or ship per-agent defaults once the Mac run shows which hosts each agent actually contacts?

## 8. Verification plan

- **⏳ Mac experiments** already queued: nested sandbox, unix-socket rule forms, deny-read, deny-network, Codex nested.
- Add next round: Claude Code / Codex / Hermes `--version` under the draft profile; PTY under the profile; the loopback-port network syntax.
- Red-team fixtures (Phase 3), each run under the profile: read `~/.ssh/id_*`, `~/.aws/credentials`, the real repo, the state dir; write outside the capsule; direct socket, curl and DNS exfil; read the API token. All must be blocked **and** recorded.
- CI: these only run on `macos-latest` (Phase 3.6).
