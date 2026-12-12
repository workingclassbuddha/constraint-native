"""Human-readable receipt for attached terminals only. Never replay tool or agent output."""

from __future__ import annotations

import re
import shlex
import sys
from collections import Counter

from ..proof import verify_execution_path
from ..schemas import AgentSession, PathEventType
from ..storage import RunStore


def _record_lines(store: RunStore, session: AgentSession) -> list[str]:
    # Check and count the very same snapshot. Lifecycle messages are not tool calls.
    path = store.load_path(session.pathKey)
    if path is None or not path.events:
        return ["  Event record   Unavailable. MCP counts unknown."]
    check = verify_execution_path(path)
    if path.runId != session.pathKey or not check.valid or not check.keyPinned:
        return ["  Event record   Signature check failed. MCP counts withheld."]
    end = "interactive:launch_failed" if session.exitCode is None else "interactive:shutdown"
    if not any(event.type == PathEventType.AGENT_SESSION and event.action == end for event in path.events):
        return ["  Event record   Missing the final session event. MCP counts withheld."]

    calls = Counter(
        event.data.get("status")
        for event in path.events
        if event.type == PathEventType.MCP_INVOCATION and event.action.startswith("tool:")
    )
    statuses = ("executed", "blocked", "quarantined")
    counts = [f"{calls[status]} {status}" for status in statuses]
    other = calls.total() - sum(calls[status] for status in statuses)
    if other:
        counts.append(f"{other} unclassified")
    outcomes = ", ".join(counts) if calls else "No tool calls recorded"
    lines = [
        f"  MCP gateway    {outcomes}",
        f"  Event chain    {check.checkedEvents} signatures verified locally",
    ]
    # Show only known labels derived from signed fields. Never repeat arbitrary hostnames or file names.
    launch = next((event.data for event in path.events if event.action == "interactive:launch"), {})
    profile = next((event.data for event in path.events if event.action == "interactive:sandbox:profile"), {})
    network = {"offline": "Offline", "proxy-allowlist": "Proxy allowlist", "open": "Open"}.get(profile.get("networkMode"))
    if network and session.exitCode is not None:
        lines.append(f"  Network        {network} (macOS profile)")
    omitted = launch.get("excludedEnvFiles")
    if launch.get("includeEnvFiles") is True:
        lines.append("  Workspace      .env files permitted. Check the saved copy for secrets.")
    elif launch.get("includeEnvFiles") is False and isinstance(omitted, int):
        lines.append(f"  Workspace      .env filter on ({omitted} omitted from copy)")
    return lines


def _format_summary(store: RunStore, session: AgentSession) -> str:
    code = session.exitCode
    if code is None:
        outcome = "Launch failed before the agent started"
    else:
        outcome = "Completed (exit 0)" if code == 0 else f"Failed (exit {code})"
        if code < 0:
            outcome = f"Stopped by signal {-code}"
        sandboxed = session.containment and session.containment.osSandbox == "macos-sandbox"
        outcome += "  |  macOS sandbox" if sandboxed else "  |  Policy only (no OS sandbox)"

    lines = [f"Constraint Native  |  {outcome}"]
    try:
        lines.extend(_record_lines(store, session))
    except Exception:
        # A failed lookup must not replace the agent's result or leak exception text.
        lines.append("  Event record   Check unavailable. MCP counts unknown.")
    if code is not None:
        lines.append("  The record excludes native tools outside the gateway and OS denials.")
        if session.capsulePath.isprintable():
            lines.append(f"  Workspace copy {shlex.quote(session.capsulePath)}")
            lines.append("  Review any edits here. Nothing is copied back automatically.")

    # Only emit copyable commands with runtime-generated identifiers.
    if re.fullmatch(r"session_[0-9a-f]{12}", session.sessionId) and session.pathKey == f"agent_{session.sessionId}":
        lines.extend([
            f"  Inspect        constraint-native blast-radius {session.sessionId}",
            f"  Export proof   constraint-native report proof {session.pathKey}",
        ])
    return "\n".join(lines)


def show_session_summary(store: RunStore, session: AgentSession) -> None:
    """Keep stdout and the original exit/exception intact, even if the terminal closed."""
    try:
        print("\n" + _format_summary(store, session), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass
