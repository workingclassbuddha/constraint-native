"""Local Mac app bridge. No approval endpoint is exposed to the runtime API."""

import json
import os
import sys

from pydantic import ValidationError

from ..agents import AgentGatewayError
from ..signing import sha256_json
from .launcher import discovery, launch, supported
from .receipts import decide, directory, history, home, load, read_review, write_json
from .workspace import Profile, Snapshot


def handle(command, payload):
    if command == "demo":
        from .demo import run_demo

        return run_demo()
    file = home() / "profile.json"
    if command in ("preview", "save"):
        profile = Profile.model_validate(payload)
        snapshot = Snapshot(profile)
        if command == "save":
            write_json(file, profile.model_dump())
        return {"count": len(snapshot.files), "skipped": snapshot.skipped, "paths": sorted(snapshot.files)}
    if command == "review":
        _, pending, fingerprint = read_review(directory(payload["id"]))
        return {**pending, "fingerprint": fingerprint}
    if command == "decide":
        decide(payload["id"], payload["fingerprint"], payload["selected"])
        return {}
    saved = Profile.model_validate(load(file)) if file.exists() else None
    if command == "run" and saved:
        launch(saved, sys.argv[2])
        return {}
    if command == "status":
        profile = saved.model_dump() if saved else None
        return {
            "profile": profile,
            "fingerprint": sha256_json(profile),
            "agents": discovery(),
            "supported": supported(),
            "history": history(saved.retention if saved else 90),
        }
    raise ValueError("Save a project and permissions first.")


def main():
    os.umask(0o077)
    os.environ["CNA_TRUST_BACKEND"] = "file"
    for key in (
        "CNA_SANDBOX_EXTRA_READ",
        "CNA_TRUST_PATH",
        "CNA_ED25519_TRUST_PATH",
        "CNA_ED25519_SIGNING_KEY",
        "CNA_GOVERNANCE_SIGNING_KEY",
        "CNA_CLAUDE_EXECUTABLE",
    ):
        os.environ.pop(key, None)
    command = sys.argv[1]
    try:
        result = handle(command, {} if command in ("run", "demo") else json.load(sys.stdin))
        if command != "run":
            print(json.dumps(result))
    except Exception as exc:
        message = "Protection unavailable. Check the runtime, storage and permissions."
        if isinstance(exc, ValidationError):
            message = "Check your selection, network hosts and retention period."
        elif isinstance(exc, (ValueError, AgentGatewayError, RuntimeError, OSError)):
            message = str(exc)
        print(message, file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
