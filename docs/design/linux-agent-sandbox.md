# Design note — Phase 2.4: a Linux runner with the same semantics as the macOS sandbox

**Status:** proposal (roadmap stretch item; design note first). Not implemented.
**Author:** Claude, Phase 2, 2026-11-26 · **Branch:** `roadmap/phase-2-containment`
**Threats:** T-C1, T-C2, T-C3, T-K1, T-K2 on Linux, where interactive agents are policy-only today.

---

## 1. Goal

Give Linux sessions the same guarantees as `docs/design/macos-agent-sandbox.md`:

- reads limited to the capsule, the managed home, the agent's install dirs and system paths
- writes limited to the session and temp
- no direct network, only the MCP broker socket and the egress proxy
- refuse to launch if the sandbox can't be applied, unless `allowUnsandboxed`

## 2. What I verified (not assumed)

On this workspace's kernel (Linux 6.18, Landlock ABI 7), with **no root, no setuid helper and no extra packages**, using raw syscalls from Python (scripts in `docs/design/experiments/`):

| Experiment | Result |
|---|---|
| Landlock FS ruleset: system dirs read/exec, capsule full access | `read_capsule` and `write_capsule` **allowed**; reading a secret outside, writing outside, and listing `$HOME` all **denied** (`PermissionError`) |
| Landlock net ruleset (ABI ≥ 4): `CONNECT_TCP` allowed only to port *P* | connect to *P* **allowed**; another local port **denied**; `1.1.1.1:443` **denied** |
| Unix-socket connect under the Landlock net ruleset | **not affected** (path lookup proceeds), so the MCP broker socket keeps working |
| `unshare --user --map-root-user --net` | unprivileged; all outbound networking **denied** |

## 3. Proposed design: Landlock first

**Why Landlock over bubblewrap:**

- In the kernel, unprivileged, inherited by every child process, and no extra install (bubblewrap isn't present here and may not be on users' machines).
- Path-beneath rules map directly onto the macOS profile's allow-lists.
- Its TCP port rules give the "only the egress proxy" network shape without a network namespace. A namespace would also cut the agent off from the proxy on the host's loopback.

**How it runs:** a tiny launcher (`python -m runtime.landlock_exec <ruleset.json> -- <agent command>`) applies the ruleset, sets `no_new_privs` and `exec`s the agent. The interactive PTY path wraps the command exactly as `sandbox-exec -f` does on macOS. The ruleset (paths, rights, port) is generated per session, and its SHA-256 is signed into the path like the macOS profile digest.

**Ruleset:**

- **Read + execute:** `/usr`, `/lib*`, `/bin`, `/etc` (minus secrets, see §5), `/proc` (self), `/dev`, the runtime source + Python (for the relay), the agent's install prefixes (same discovery as macOS).
- **Full access:** the capsule, the managed home, a per-session temp dir (`TMPDIR` points there).
- **Network** (only when `CNA_EGRESS_ALLOW` is set): `CONNECT_TCP` to the egress proxy port only.
- Everything else is denied by Landlock's default: **deny-by-default**, unlike the macOS allow-default profile. That's feasible here because Landlock rules are coarse, path-beneath grants, not per-operation filters.

**ABI handling:** probe the ABI at launch.

- Below ABI 1 (kernel < 5.13): no Landlock, so refuse unless `allowUnsandboxed`.
- ABI 1–3: FS rules only. If an allowlist is set, refuse network-deny unless the user accepts proxy-advisory.
- ABI ≥ 4: FS + TCP. ABI ≥ 6 can also scope abstract Unix sockets and signals; add when available.

## 4. Residual risks (stated, not hidden)

- **TCP rules are by port, not host.** A remote host listening on the proxy's (random, high) port number would be reachable. Mitigations: the proxy port is random per session; optionally add a network namespace with a Unix-socket–backed forwarder (more moving parts; decision 3).
- **No UDP/DNS filtering** in Landlock's net rules. DNS exfiltration over UDP stays possible unless a namespace is used. Recorded honestly in `containment.network`.
- `/etc` and `/proc` reads can leak host details (not secrets in a normal setup). `/proc` is limited to `self` where possible.
- Requires a kernel with Landlock enabled. Many distros have it (Ubuntu 22.04+, Fedora, Debian 12); container runtimes may block the syscalls. Probe and refuse.

## 5. Decisions for review

1. **Mechanism:** Landlock-only (recommended: verified, no dependencies), or bubblewrap (namespaces, needs installing)?
2. **Default on Linux:** refuse when Landlock is unavailable, matching macOS (recommended once implemented), or keep policy-only as the default with a warning?
3. **UDP/DNS gap:** accept and record it (recommended for v1), or add a network namespace + forwarder now?
4. **Scope:** interactive sessions first (recommended), then one-shot runs and plugins, replacing the Linux "policy-only" plugin fallback.

## 6. Verification plan

- Port the macOS real-enforcement test (`test_real_macos_sandbox_blocks_home_and_repo_but_allows_the_capsule`) to a Linux twin that runs in CI on `ubuntu-latest` (Landlock is available there; to confirm in CI).
- Red-team scenarios (Phase 3) run on both platforms with platform-specific expectations (e.g. DNS exfil expected *blocked* on macOS, *recorded gap* on Linux v1).
