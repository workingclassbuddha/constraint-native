# Design note — Task 2b: the runtime is the only signer

**Status:** proposal, awaiting review (roadmap 🛑). Nothing here is implemented yet.
**Author:** Claude, Phase 1, 2026-11-26 · **Branch:** `roadmap/phase-1-trust-core`
**Threats addressed:** T-K1, T-K2, T-S1, T-S2 (and it unblocks T-C1/T-C3 work in Phase 2.2) · **Claims:** C-P1, C-P5, C-W4, C-S3

---

## 1. Problem

The per-session MCP gateway (`runtime.cli mcp stdio-gateway`) is a **full peer of the runtime**:

| The gateway process… | Because… | Evidence |
|---|---|---|
| opens the proof database | it builds `RunStore()` from `CNA_SQLITE_PATH` | `cli.py:754–757` |
| signs path events | `RunStore.append_path_event` calls `sign_json`, which loads the trust key | `storage.py:455–468`, `signing.py` |
| runs upstream MCP servers | `MCPGateway.invoke_tool` spawns them | `mcp_gateway.py:498` |
| knows the canary values | `CNA_AGENT_CANARY_JSON` in its env | `agents.py` `_gateway_env` |
| labels its own events | `--source real_mcp_gateway` comes from a config file | managed configs |

The gateway is launched **by the agent** (it's the agent's MCP server), from a config file **in the agent's managed home**. That file names the DB path, the trust key location and the canaries, so anything the gateway can do, a hostile agent can do: read that config, open the DB, load the key, and append or rewrite signed history. Phase 1 Tasks 1 and 2a narrowed this (no key *values*, key out of the repo, pinned verification) but couldn't close it. As long as the gateway signs, the key has to be reachable from the agent's process tree.

## 2. Goal

> Nothing the agent can launch, read or talk to holds signing ability, the proof DB, or canary values. The agent can only **ask** for governed actions; the runtime decides, executes, records and signs.

Non-goals for 2b: OS sandboxing (Phase 2.2), network brokering (Phase 2.3), upstream manifest pinning (Phase 2.5).

## 3. Proposed design

### 3.1 Shape

```
 agent process ──stdio──▶ relay (runtime.cli mcp stdio-relay)          [agent's tree: holds only a session token]
                              │  framed JSON over a Unix socket
                              ▼
                   session broker (thread in the runtime process)      [runtime: key, DB, canaries, policy, upstreams]
                              │
                              ├─ policy (capability grant + MCP tool policy)
                              ├─ native tools / upstream MCP execution
                              ├─ secret + injection scanning (knows canaries)
                              └─ RunStore.append_path_event (redact → sign → store)
```

- **Relay** replaces the stdio gateway in agent configs. It's a dumb pipe: reads MCP JSON-RPC lines from stdin, forwards each to the broker with the session token, writes the broker's reply to stdout. No `RunStore`, no `TrustStore`, no policy, no upstream spawning. Its config entry contains only the socket path and the session token.
- **Session broker** runs inside whichever process launched the session: the FastAPI runtime for app/API launches, or the CLI process for `constraint-native launch`, which already stays alive for the whole attached session (`run_attached_interactive_session` waits on the agent). It listens on a Unix domain socket at `<state dir>/run/<sessionId>.sock` (dir 0700, socket 0600), serves exactly one session, and is torn down at session shutdown.

### 3.2 The session token

- 32 random bytes, created at launch, held in runtime memory and written only into the relay's config entry.
- Authorises **requests for this session's governed tools**, nothing else: it doesn't choose event content, can't append free-form events, can't touch another session, and can't reach the HTTP API (separate token, T-A4).
- Revoked when the session ends (socket closed, token dropped).
- **Why it's acceptable that the agent can read it:** holding the token lets the agent do exactly what it can already do through MCP, under the same policy, budget and recording. It can't forge history, because the broker writes events itself from what it actually executed.

### 3.3 Fail closed

- Relay can't connect, gets a bad token, or the broker is gone → every `tools/call` returns a JSON-RPC error (`-32001 broker unavailable`), and `initialize`/`tools/list` return an error too. **There is no local fallback** that executes tools.
- Broker restart (e.g. the API server restarts mid-session) = session over. The session is marked `detached`, consistent with today's UI language.

### 3.4 Labels come from the runtime

The event `source` (`real_mcp_gateway` / `fixture_mcp_gateway`) is set by the broker from the session record, not from a CLI flag in an agent-readable config.

### 3.5 Redact before signing, at one chokepoint

`RunStore.append_path_event` runs the secret scanner (with the session's canaries) over `event.data` **before** signing, and records labels in `data.redactionLabels`. Every signed event, and so the canonical exported `path.json`, is then safe to share, whichever code path produced it. This closes the remaining C-S3 gap (run-trace mirroring of file observations).

### 3.6 Fixture agents

Fixture agents (`FIXTURE_AGENT_CODE`, `HERMES_FIXTURE_AGENT_CODE`) currently spawn the gateway themselves. They'll spawn the **relay** instead, so the fixture path exercises the same broker code that real agents use, which is a test-coverage win.

## 4. What changes, file by file (estimate)

| Area | Change | Size |
|---|---|---|
| `runtime/session_broker.py` (new) | Unix-socket server thread, token check, request dispatch into `MCPGateway`, lifecycle | ~200 lines |
| `runtime/cli.py` | `mcp stdio-relay` command; keep `stdio-gateway` for one release, behind `CNA_ALLOW_LEGACY_GATEWAY=1`, then remove | ~80 |
| `runtime/agents.py` | start/stop broker per session; managed configs reference relay + socket + token only; `_gateway_env` reduced to `{}` plus `PYTHONPATH`; fixture code uses relay | ~120 changed |
| `runtime/storage.py` | redact-before-sign in `append_path_event` | ~20 |
| `runtime/mcp_gateway.py` | callable from the broker unchanged; `source` passed in from the session | small |
| Tests | relay has no DB/key/canary access; configs contain only socket + token; bad token / dead broker → errors and nothing executed or recorded; agent can't append free-form events via the token; redaction at the chokepoint; fixture runs go through the broker | ~15 tests |
| Docs | security-boundaries, threat model (T-K1/T-K2 → mitigated pending 2.2), claims C-P1/C-P5/C-W4/C-S3 | — |

Swift app: no change expected (it talks HTTP to the runtime, not to the gateway). To be confirmed on macOS.

## 5. What 2b does **not** fix (and why it still matters)

Without an OS sandbox, a same-uid agent can still read the key file in the per-user state dir and open the DB file directly. 2b removes every *legitimate* reason for the agent's process tree to touch the key, DB or canaries. That's what lets Phase 2.2's sandbox profile deny the whole state dir and `<repo>/.cna` to the agent outright, which is what actually closes T-K1/T-K2. 2b is the prerequisite, not the end state.

## 6. Decisions I need from you

1. **Transport: Unix socket (recommended) or loopback HTTP?** Unix socket: no port, filesystem permissions as an extra layer, simple to run in the CLI process. HTTP: reuses FastAPI, but the CLI launch path would need to start a server and pick a port. I recommend the Unix socket.
2. **Redact before signing: always (recommended), or keep raw local evidence?** Always-redact makes every bundle shareable but loses the raw secret from local evidence. The alternative keeps raw data in an unsigned 0600 side table for local forensics only. I recommend always-redact; secrets in evidence are a liability.
3. **Legacy `stdio-gateway`: keep one release behind a flag, or remove now?** I recommend keeping it behind `CNA_ALLOW_LEGACY_GATEWAY=1` with a loud warning, then removing in Phase 2.
4. **Move capsules and the SQLite DB out of `<repo>/.cna` as part of 2b?** Today the agent's cwd sits inside the real repo, and the DB is in the repo tree. Moving both to `<state dir>/repos/<repo-hash>/` means a plain `cd ../..` no longer lands in the repo, and Phase 2.2's profile gets simpler. Costs: migration for existing `.cna` data, and app/script paths change. I'd do it, but as its own task right after 2b rather than inside it.
5. **macOS Keychain as the default backend?** The app currently forces the file backend. The Keychain might keep the key away from other same-user processes, but items added via the `security` CLI may be readable by any process that runs `security`. I need to check the item's access control on your Mac before recommending either way.

## 7. Verification plan

- Unit + integration tests listed in §4, written first.
- Re-run audit experiment E1 against a bundle recorded through the broker.
- New experiment: a fixture "hostile agent" that reads its managed config and tries to (a) open the DB, (b) sign an event, (c) append via the session token. All must fail or be recorded as governed calls.
- Full standard checks; macOS checks owed.
