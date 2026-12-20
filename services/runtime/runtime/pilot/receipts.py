"""Private per-session evidence and one-shot, attended review. Never mounted on HTTP or MCP."""

from __future__ import annotations

import fcntl
import getpass
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from ..proof import verify_execution_path, verify_proof_file
from ..reports import export_proof_report
from ..schemas import AgentStatus, ExecutionPath, ProofReportRequest
from ..signing import sha256_json
from ..state_paths import default_state_dir, ensure_private_dir
from .broker import AuditStore
from .workspace import PROVIDERS, Profile, Snapshot, digest, parent, read_file


def home():
    return ensure_private_dir(default_state_dir() / "protected", restrict_existing=True)


def write_json(path, value):
    tmp = path.with_name("." + secrets.token_hex(12))
    with tmp.open("x", encoding="utf-8") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(value, out)
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(path)


def load(path):
    return json.loads(path.read_bytes())


@contextmanager
def exclusive(folder):
    with (folder / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def directory(identifier):
    if not re.fullmatch("[a-f0-9]{32}", identifier):
        raise ValueError("Invalid receipt.")
    folder = home() / identifier
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Receipt unavailable.")
    return folder


def status(folder, phase, **extra):
    write_json(folder / "status.json", {"id": folder.name, "phase": phase, **extra})


def start_record(store, run, snapshot: Snapshot):
    store.record(
        run,
        "project:permissions",
        user=getpass.getuser(),
        profile=snapshot.profile.model_dump(),
        inventory=[{"path": p, "hash": digest(v)} for p, v in sorted(snapshot.files.items())],
        skipped=snapshot.skipped,
    )


def seal(folder, store, run, phase, pending=None):
    store.record(
        run,
        "project:receipt",
        phase=phase,
        reviewHash=sha256_json(pending) if pending else None,
        receipt=folder.name,
        coverage=(
            "Simulated agent, real gateway decision. Only the disposable sample files were checked."
            if phase == "demo"
            else "Gateway file calls and proxy destinations only. Built-in tools, OS denials, prompts and encrypted traffic contents are outside the receipt."
        ),
    )
    report = export_proof_report(store, ProofReportRequest(pathKey=run, outDir=str(folder / "proofs")))
    result = report.verification
    if not result or not (result.valid and result.complete and result.keyPinned and result.verifiedFiles):
        raise ValueError("Receipt could not be verified.")
    status(folder, phase, bundle=Path(report.reportPath).parent.name)


def finish(folder, store, run, snapshot, success):
    changes = snapshot.changes() if success else []
    pending = None
    if changes:
        pending = {"root": snapshot.profile.root, "identity": snapshot.identity, "changes": changes}
        write_json(folder / "review.json", pending)
    seal(folder, store, run, "review" if changes else "finished" if success else "incomplete", pending)


def verified(folder, info):
    name = info["bundle"]
    if not re.fullmatch(r"[\w.-]+", name) or name.startswith("."):
        raise ValueError("Invalid receipt location.")
    bundle = folder / "proofs" / name
    check = verify_proof_file(bundle)
    if not (check.valid and check.complete and check.keyPinned and check.verifiedFiles):
        raise ValueError("Receipt verification failed.")
    path = ExecutionPath.model_validate_json((bundle / "path.json").read_bytes())
    verification = verify_execution_path(path)
    if not verification.valid or not verification.complete or not path.events:
        raise ValueError("Untrusted record.")
    last = path.events[-1]
    if last.action != "project:receipt" or last.data["receipt"] != folder.name or last.data["phase"] != info["phase"]:
        raise ValueError("Receipt mismatch.")
    return path, bundle


def read_review(folder):
    info = load(folder / "status.json")
    if info["phase"] != "review":
        raise ValueError("Review unavailable.")
    path, _ = verified(folder, info)
    pending = load(folder / "review.json")
    fingerprint = sha256_json(pending)
    if path.status != AgentStatus.COMPLETED or path.events[-1].data["reviewHash"] != fingerprint:
        raise ValueError("Draft changed or session incomplete. Application refused.")
    return path, pending, fingerprint


def overview(folder):
    info = load(folder / "status.json")
    if info["phase"] in ("starting", "active", "applying"):
        try:
            with exclusive(folder):
                # A crashed launcher can no longer attest to what happened.
                info = load(folder / "status.json")
                if info["phase"] in ("starting", "active", "applying"):
                    status(folder, "incomplete")
                    return {"id": folder.name, "phase": "incomplete"}
        except BlockingIOError:
            return {"id": folder.name, "phase": info["phase"], "agent": info.get("agent")}
    if "bundle" not in info:
        return {"id": folder.name, "phase": "incomplete"}
    path, bundle = verified(folder, info)
    permission = next(e.data for e in path.events if e.action == "project:permissions")
    demo = next((e.data for e in path.events if e.action == "demo:comparison"), None)
    events = [
        e for e in path.events if e.action in ("project:tool", "network:connect", "project:decision", "project:applied")
    ]
    reads = sorted({p for e in events for p in e.data.get("filesRead", [])})
    proposals = sorted({e.data["path"] for e in events if e.data.get("draftHash")})
    blocked = [
        f"{e.data.get('tool', 'Connection')} · {e.data.get('reason', 'Denied')}"
        for e in events
        if e.data.get("allowed") is False
    ]
    return {
        **info,
        "id": folder.name,
        "bundle": str(bundle),
        "agent": "Simulated agent" if demo else PROVIDERS[permission["profile"]["agent"]].label,
        "demo": demo,
        "project": permission["profile"]["root"],
        "user": permission["user"],
        "permissions": None if demo else permission["profile"],
        "skipped": permission["skipped"],
        "started": path.startedAt.isoformat(),
        "seconds": int((path.completedAt - path.startedAt).total_seconds()),
        "reads": reads,
        "proposed": proposals,
        "blocked": blocked,
        "coverage": path.events[-1].data["coverage"],
        "hosts": sorted({e.data["host"] for e in events if "host" in e.data}),
        "applied": [e.data["path"] for e in events if e.action == "project:applied"],
        "discarded": [p for e in events for p in e.data.get("discarded", [])],
        "backups": str(folder / "backups") if (folder / "backups").exists() else None,
    }


def history(retention):
    result = []
    for folder in home().iterdir():
        if not re.fullmatch("[a-f0-9]{32}", folder.name) or folder.is_symlink() or not folder.is_dir():
            continue
        try:
            stamp = (folder / "status.json").stat().st_mtime
            if stamp < time.time() - retention * 86400:
                try:
                    with exclusive(folder):
                        if (folder / "status.json").stat().st_mtime == stamp:
                            shutil.rmtree(folder)
                            continue
                except BlockingIOError:
                    pass
            result.append(overview(folder))
        except Exception:
            result.append({"id": folder.name, "phase": "unverified"})
    return sorted(result, key=lambda r: r.get("started", "~"), reverse=True)


def confirm(root, paths, fingerprint):
    if sys.platform != "darwin":
        raise ValueError("Review requires the Mac app.")
    # Static AppleScript, untrusted strings only as argv. The session sandbox denies Apple Events.
    script = """on run argv
        display dialog (item 1 of argv) with title "Constraint Native" buttons {"Cancel", "Apply changes"} default button "Cancel" cancel button "Cancel" with icon caution
    end run"""
    message = f"Apply {len(paths)} reviewed changes in {root}?\n\n" + "\n".join(paths[:8])
    if len(paths) > 8:
        message += f"\n…and {len(paths) - 8} more"
    message += f"\n\nReview {fingerprint[:12]} · Unselected drafts will be discarded."
    return (
        subprocess.run(["/usr/bin/osascript", "-e", script, message], capture_output=True, timeout=120).returncode == 0
    )


def check_target(fd, name, change):
    try:
        text, mode = read_file(fd, name)
    except FileNotFoundError:
        if change["before"] is None:
            return 0o600
    else:
        if text == change["before"]:
            return mode
    raise ValueError(f"Original changed. Review again in a new session: {change['path']}")


def replace_one(folder, root, change):
    with parent(root, change["path"]) as (fd, name):
        mode = check_target(fd, name, change)
        if change["before"] is not None:
            backup = folder / "backups" / change["path"]
            backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with backup.open("xb") as out:
                out.write(change["before"].encode())
                out.flush()
                os.fsync(out.fileno())
        temp = ".cna-" + secrets.token_hex(16)
        file = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(file, "wb") as out:
                out.write(change["after"].encode())
                out.flush()
                os.fchmod(out.fileno(), mode)
                os.fsync(out.fileno())
            check_target(fd, name, change)
            if change["before"] is None:
                os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            else:
                os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass


def decide(identifier, fingerprint, selected):
    folder = directory(identifier)
    with exclusive(folder):
        path, pending, expected = read_review(folder)
        changes = {c["path"]: c for c in pending["changes"]}
        if (
            expected != fingerprint
            or not isinstance(selected, list)
            or len(set(selected)) != len(selected)
            or not set(selected) <= changes.keys()
        ):
            raise ValueError("The review selection changed.")
        store = AuditStore(folder / "events.db")
        stored = store.load_path(path.runId)
        if not stored or stored.events != path.events or stored.status != path.status:
            raise ValueError("Stored record changed. Application refused.")
        permissions = next(e.data["profile"] for e in path.events if e.action == "project:permissions")
        profile = Profile.model_validate(permissions)
        if selected:
            root = profile.check()
            if str(root) != pending["root"] or [root.stat().st_dev, root.stat().st_ino] != pending["identity"]:
                raise ValueError("Project moved. Start a new session.")
            if not confirm(root, selected, fingerprint):
                raise ValueError("Cancelled. No files changed.")
            for name in selected:
                if profile.access(name) != "draft":
                    raise ValueError("Outside the approved scope.")
                with parent(root, name) as (fd, leaf):
                    check_target(fd, leaf, changes[name])
        status(folder, "applying")
        try:
            store.record(
                path.runId,
                "project:decision",
                approved=selected,
                discarded=sorted(changes.keys() - set(selected)),
                reviewHash=fingerprint,
            )
            for name in selected:
                store.record(path.runId, "project:applying", path=name)
                replace_one(folder, root, changes[name])
                store.record(
                    path.runId,
                    "project:applied",
                    path=name,
                    filesWritten=[name],
                    contentHash=digest(changes[name]["after"]),
                )
            seal(folder, store, path.runId, "applied" if selected else "discarded")
            (folder / "review.json").unlink(missing_ok=True)
        except Exception:
            status(folder, "incomplete")
            if not store.failed.is_set():
                seal(folder, store, path.runId, "incomplete")
            raise
