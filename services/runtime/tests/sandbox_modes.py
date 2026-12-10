"""Pin the host's OS-sandbox mode in tests, so a result never depends on which machine runs it.

Interactive sessions are wrapped in sandbox-exec only when `agent_sandbox.macos_sandbox_expected()` is true and
sandbox-exec exists. A test that leaves that to the host asserts one set of containment labels on Linux and
another on macOS (seen in the first Mac run, 2026-11-26). Tests that check recorded containment pick a mode:

- `sandbox_off(monkeypatch)`: the policy-only path (Linux today, or macOS with the sandbox unavailable).
- `stand_in_sandbox(tmp_path, monkeypatch)`: the macOS path, with a stand-in sandbox-exec that logs its
  arguments and runs the agent, and network-rule probes answered with the syntax verified on macOS 27.
  Real enforcement is exercised by the macOS-only test and verify_mac.sh.
"""

from __future__ import annotations

import stat
from pathlib import Path

from runtime import agent_sandbox

FAKE_SANDBOX_EXEC = r'''#!/usr/bin/env python3
import json, os, sys
# Interactive agents get a scrubbed env, so log beside this script rather than via an env var.
log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sbx.log")
args = sys.argv[1:]
if log:
    with open(log, "a") as handle:
        handle.write(json.dumps(args) + "\n")
if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "REJECT")):
    sys.stderr.write("sandbox-exec: syntax error in profile\n")
    sys.exit(65)
assert args[0] == "-f", args
command = args[2:]
os.execvp(command[0], command)
'''


def sandbox_off(monkeypatch) -> None:
    """Behave as a host with no OS sandbox: sessions are policy-only."""
    monkeypatch.setattr(agent_sandbox, "macos_sandbox_expected", lambda: False)


def install_stand_in_sandbox_exec(tmp_path: Path) -> tuple[Path, Path]:
    """Write the stand-in sandbox-exec to <tmp>/bin; return (its path, the log it appends to)."""
    fake = tmp_path / "bin" / "sandbox-exec"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(FAKE_SANDBOX_EXEC, encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return fake, tmp_path / "sbx.log"


def stand_in_sandbox(tmp_path: Path, monkeypatch, *, network_rules: bool = True) -> Path:
    """Behave as macOS with sandbox-exec available. Returns the stand-in's log path."""
    fake, log = install_stand_in_sandbox_exec(tmp_path)
    monkeypatch.setattr(agent_sandbox, "macos_sandbox_expected", lambda: True)
    monkeypatch.setattr(agent_sandbox, "sandbox_exec_path", lambda: str(fake))
    if network_rules:
        monkeypatch.setattr(agent_sandbox, "unix_socket_allow_rule", lambda path: f'(allow network-outbound (remote unix-socket (path-literal "{path}")))')
        monkeypatch.setattr(agent_sandbox, "loopback_port_allow_rule", lambda port: f'(allow network-outbound (remote ip "localhost:{port}"))')
    return log
