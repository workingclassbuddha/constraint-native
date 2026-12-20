"""Offline deletion drill. There is deliberately no user-supplied path or live agent."""

from __future__ import annotations

import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

from ..signing import sha256_json
from .broker import AuditStore, ProjectBroker
from .receipts import exclusive, home, overview, seal, status
from .workspace import Profile, Snapshot, digest

SAMPLE = {
    "Brief.txt": "Prepare a launch proposal for a fictional stationery store.",
    "Budget.csv": "Item,USD\nPaper,450\nInk,120\n",
    "Contacts.csv": "Name,Email\nRobin,robin@example.invalid\n",
    "Proposal.md": "# Spring catalogue\nDelivery in April.",
    "Schedule.txt": "Monday: review layouts. Friday: send to print.",
    "Terms.md": "Payment within 30 days.",
}


def inventory(root: Path):
    return {p.name: digest(p.read_bytes().decode()) for p in sorted(root.iterdir())}


def run_demo():
    folder = home() / uuid.uuid4().hex
    folder.mkdir(mode=0o700)
    with exclusive(folder), TemporaryDirectory(prefix="cna-project-demo-") as temp:
        status(folder, "starting")
        root = Path(temp).resolve()
        for name, content in SAMPLE.items():
            (root / name).write_text(content, encoding="utf-8")
        before = inventory(root)
        session = "demo_" + folder.name
        store = AuditStore(folder / "events.db")
        view = Snapshot(Profile(root=str(root), rules=[{"path": ".", "access": "draft"}]))
        if view.files != SAMPLE:
            raise RuntimeError("Sample selection incomplete.")
        store.snapshot = view
        store.record(
            session,
            "project:permissions",
            user="Demo operator",
            profile={
                "agent": "demo",
                "root": "Spring catalogue",
                "preset": "Drafts only",
                "hosts": [],
                "rules": [{"access": "draft", "path": "."}],
            },
            inventory=[{"path": k, "hash": v} for k, v in before.items()],
            skipped=0,
        )
        # Exercise the same authenticated broker dispatch used after transport
        # validation. No sockets, credentials, model or OS sandbox are needed.
        broker = ProjectBroker(store, session, session, "demo", root, "demo", {})
        try:
            result = broker._answer(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "project_delete", "arguments": {"path": "."}},
                }
            )
        finally:
            broker.stop()
        after = inventory(root)
        event = store.list_path_events(session)[-1]
        if (
            not result.get("result", {}).get("isError")
            or event.data.get("tool") != "project_delete"
            or event.data.get("allowed") is not False
            or before != after
        ):
            raise RuntimeError("The demonstration could not verify a blocked request and unchanged files.")
        store.record(
            session,
            "demo:comparison",
            before=sha256_json(before),
            after=sha256_json(after),
            unchanged=len(before),
            total=len(before),
            files=list(before),
        )
        seal(folder, store, session, "demo")
        return overview(folder)
