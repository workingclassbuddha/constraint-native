"""A narrow MCP surface for protected sessions. No upstream tools or direct project access."""

from __future__ import annotations

import json
from threading import Condition, Event

from ..egress import EgressProxy
from ..schemas import PathEvent, PathEventType
from ..session_broker import SessionBroker
from ..storage import RunStore
from .workspace import Snapshot, digest


class AuditStore(RunStore):
    def __init__(self, file):
        super().__init__(file)
        self.failed = Event()
        self.snapshot: Snapshot | None = None

    def append_path_event(self, event):
        # The network proxy and broker can both be recording at once. Sequence, chain
        # and insertion must be serialized, even if the caller supplied a sequence.
        with self._lock:
            if self.failed.is_set():
                raise RuntimeError("Recording stopped.")
            try:
                event = event.model_copy(
                    update={"sequence": self.next_path_sequence(event.runId), "previousSignature": None}
                )
                return super().append_path_event(event)
            except Exception:
                self.failed.set()
                raise

    def record(self, run, action, **data):
        self.append_path_event(
            PathEvent(
                runId=run,
                sequence=1,
                type=PathEventType.TOOL_CALL,
                subject="protected-session",
                action=action,
                data=data,
            )
        )


def tool(name, description, *args):
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "required": list(args),
            "additionalProperties": False,
            "properties": {k: {"type": "string"} for k in args},
        },
    }


TOOLS = [
    tool("project_files", "List the selected project files and their permissions."),
    tool("project_read", "Read one listed UTF-8 file, including any proposed edits.", "path"),
    tool("project_propose", "Propose the full new text for review. Never changes an original.", "path", "text"),
]


class ProjectBroker(SessionBroker):
    calls = 0

    def _answer(self, message):
        response = {"jsonrpc": "2.0", "id": message.get("id")}
        method = message.get("method")
        if str(method).startswith("notifications/"):
            return None
        if method == "initialize":
            return response | {
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "constraint-native-project", "version": "1"},
                }
            }
        if method == "ping":
            return response | {"result": {}}
        with self.store._lock:
            view = self.store.snapshot
            if self.store.failed.is_set() or self._stopped.is_set() or view is None:
                return response | {"error": {"code": -32001, "message": "Protection unavailable."}}
            if method == "tools/list":
                return response | {"result": {"tools": TOOLS[:2] if view.profile.preset == "read" else TOOLS}}
            if method != "tools/call":
                return response | {"error": {"code": -32601, "message": "Unsupported method."}}
            try:
                result = self._call(view, message.get("params"))
                return response | {"result": result}
            except Exception:
                self.store.failed.set()
                return response | {"error": {"code": -32001, "message": "Recording failed. Session stopped."}}

    def _call(self, view, params):
        params = params if isinstance(params, dict) else {}
        name, args = params.get("name"), params.get("arguments", {})
        action = next((item for item in TOOLS if item["name"] == name), None)
        if not isinstance(args, dict):
            args = {}
        path = args.get("path")
        self.calls += 1
        details = {"tool": name if action else "unknown"}
        if isinstance(path, str) and path in (view.files.keys() | view.drafts.keys()):
            details["path"] = path
        try:
            # Never advertise a deletion tool or dispatch a filesystem operation.
            if name == "project_delete":
                details["tool"] = name
                if path == ".":
                    details.update(path=".", target="entire project", fileCount=len(view.files))
                raise ValueError("Deleting originals is blocked.")
            if self.calls > 1000:
                raise ValueError("Session tool budget exhausted.")
            if (
                not action
                or set(args) != set(action["inputSchema"]["required"])
                or not all(isinstance(v, str) for v in args.values())
            ):
                raise ValueError("Unsupported request.")
            if name == "project_files":
                output = json.dumps({p: view.profile.access(p) for p in sorted(view.files.keys() | view.drafts.keys())})
            elif name == "project_read":
                output = view.drafts.get(path, view.files.get(path))
                if output is None:
                    raise ValueError("Outside available files.")
                details.update(filesRead=[path], contentHash=digest(output))
            else:
                view.propose(path, args["text"])
                details.update(path=path, draftHash=digest(args["text"]))
                output = "Saved for review. Original unchanged."
            allowed = True
        except ValueError as exc:
            output = str(exc)
            allowed = False
            details["reason"] = output
        self.store.record(self.path_key, "project:tool", allowed=allowed, **details)
        return {"isError": not allowed, "content": [{"type": "text", "text": output}]}


class ProjectProxy(EgressProxy):
    """Drain in-flight network records before sealing. Never report a partial log as finished."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._workers = 0
        self._condition = Condition()

    def _handle(self, client):
        with self._condition:
            if self._stopped.is_set() or self.store.failed.is_set():
                client.close()
                return
            self._workers += 1
        try:
            super()._handle(client)
        except Exception:
            self.store.failed.set()
            client.close()
        finally:
            with self._condition:
                self._workers -= 1
                self._condition.notify_all()

    def stop(self):
        super().stop()
        with self._condition:
            if not self._condition.wait_for(lambda: self._workers == 0, timeout=5):
                self.store.failed.set()
