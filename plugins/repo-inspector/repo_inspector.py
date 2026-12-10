#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

MAX_BYTES = 16000


def within(root: Path, target: str) -> Path:
    candidate = (root / target).resolve()
    if root != candidate and root not in candidate.parents:
        raise ValueError(f"path escapes cwd: {target}")
    return candidate


def inspect_repo(cwd: str, arguments: dict[str, Any]) -> dict[str, Any]:
    root = Path(cwd).resolve()
    requested = str(arguments.get("path") or ".")
    pattern = str(arguments.get("pattern") or "TODO|FIXME|def |class |return |assert ")
    target = within(root, requested)
    regex = re.compile(pattern)
    facts: list[dict[str, Any]] = []
    files = [target] if target.is_file() else [path for path in target.rglob("*") if path.is_file()]
    for path in files:
        if any(part in {".git", ".venv", "node_modules", ".cna", "__pycache__"} for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")[:MAX_BYTES]
        except (UnicodeDecodeError, OSError):
            continue
        matches = []
        for index, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                matches.append({"line": index, "text": line.strip()[:240]})
            if len(matches) >= 8:
                break
        if matches:
            facts.append({"path": str(path.relative_to(root)), "matches": matches})
        if len(facts) >= 24:
            break
    return {
        "ok": True,
        "output": json.dumps({"facts": facts}, sort_keys=True),
        "facts": facts,
    }


def native_main() -> int:
    payload = json.loads(sys.stdin.read() or "{}")
    result = inspect_repo(str(payload.get("cwd") or "."), dict(payload.get("arguments") or {}))
    print(json.dumps(result, sort_keys=True))
    return 0


def mcp_main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        response: dict[str, Any]
        if method == "initialize":
            response = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {"protocolVersion": "2025-06-18", "serverInfo": {"name": "Repo Inspector", "version": "1.0.0"}},
            }
        elif method == "tools/list":
            response = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {"tools": [{"name": "inspect", "description": "Inspect repository files for structured facts."}]},
            }
        elif method == "tools/call":
            params = request.get("params") or {}
            arguments = dict(params.get("arguments") or {})
            cwd = str(arguments.pop("cwd", "."))
            result = inspect_repo(cwd, arguments)
            response = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {"content": [{"type": "text", "text": result["output"]}], "facts": result["facts"], "isError": False},
            }
        else:
            response = {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": -32601, "message": "method not found"}}
        print(json.dumps(response, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(mcp_main() if "--mcp" in sys.argv else native_main())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        raise SystemExit(1)
