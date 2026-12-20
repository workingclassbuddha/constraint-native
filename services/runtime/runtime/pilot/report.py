"""Render only signed metadata. Never insert a file body or raw Markdown into a receipt."""

from __future__ import annotations

import json

from ..schemas import ExecutionPath
from .workspace import PROVIDERS


def receipt_lines(path: ExecutionPath):
    permissions = next(e.data for e in path.events if e.action == "project:permissions")
    profile = permissions["profile"]
    final = path.events[-1].data
    demo = next((e.data for e in path.events if e.action == "demo:comparison"), None)
    agent = "Simulated agent" if demo else PROVIDERS[profile["agent"]].label
    rows = [
        f"# {agent} session receipt",
        "",
        "    " + final["phase"].capitalize(),
        "    Local user  " + permissions["user"],
        "    Project     " + profile["root"],
        "    Started     " + str(path.startedAt),
        "    Duration    " + str(int((path.completedAt - path.startedAt).total_seconds())) + " seconds",
        "    Access      " + profile["preset"],
        "    Hosts       " + ", ".join(profile["hosts"]),
        "    Skipped     " + str(permissions["skipped"]) + " entries",
        "",
        "## Selected paths",
        "",
    ]
    for rule in profile["rules"]:
        rows.append(f"    {rule['access']:8} {rule['path']}")
    rows += ["", "## Recorded actions", ""]
    for event in path.events:
        data = event.data
        if event.action in {"project:tool", "network:connect"}:
            label = "Allowed" if data.get("allowed") else "Blocked"
            value = data.get("host") or data.get("path") or ""
            reason = data.get("reason", "")
            rows.append(
                f"    {label}  {data.get('tool', 'connection')}  {json.dumps(value, ensure_ascii=False)}  {reason}"
            )
        elif event.action == "demo:comparison":
            rows.append(f"    Checked  {data['unchanged']} of {data['total']} originals unchanged")
            rows.append("    Before   " + data["before"])
            rows.append("    After    " + data["after"])
        elif event.action == "project:decision":
            for action in ("approved", "discarded"):
                rows.extend(f"    {action.capitalize()}  {p}" for p in data[action])
        elif event.action == "project:applied":
            rows.append("    Applied  " + data["path"])
    return [*rows, "", final["coverage"], "", "## Event timeline", ""]
