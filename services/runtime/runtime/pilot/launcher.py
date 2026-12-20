"""The attended Mac launch uses the existing managed Claude adapter, broker and proxy."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

from .. import agent_sandbox
from ..agents import AgentGateway
from ..agents.interactive import _InteractiveProcess
from ..schemas import InteractiveAgentStartRequest
from .broker import AuditStore, ProjectBroker, ProjectProxy
from .receipts import exclusive, finish, home, start_record, status
from .workspace import Snapshot


class ProtectedGateway(AgentGateway):
    broker_type = ProjectBroker
    proxy_type = ProjectProxy
    restricted_reads = True

    def _workspace_plan(self, workspace, **kwargs):
        return [SimpleNamespace(kind="file", relative=Path(name)) for name in self.store.snapshot.files]

    def _prepare_capsule(self, workspace, capsule_workspace, **kwargs):
        # Never expose snapshot or drafts as files to Claude or to children of the relay.
        capsule_workspace.mkdir(mode=0o700, parents=True)
        return self.store.snapshot.skipped


def discovery():
    search = os.pathsep.join((str(Path.home() / ".local/bin"), "/opt/homebrew/bin", "/usr/local/bin", os.defpath))
    return {name: shutil.which(name, path=search) for name in ("claude", "codex", "hermes", "openclaw")}


def supported():
    return sys.platform == "darwin" and platform.machine() == "arm64" and bool(agent_sandbox.sandbox_exec_path())


def launch(profile, fingerprint):
    from ..signing import sha256_json

    if not supported():
        raise ValueError("Protected sessions require Apple silicon and the macOS sandbox.")
    if sha256_json(profile.model_dump()) != fingerprint:
        raise ValueError("Permissions changed. Reopen the menu and launch again.")
    executable = discovery()["claude"]
    if not executable:
        raise ValueError("Install Claude Code first.")
    snapshot = Snapshot(profile)
    if Path(executable).resolve().is_relative_to(Path(profile.root)):
        raise ValueError("Install Claude Code outside the project.")
    secret = subprocess.run(
        ["/usr/bin/security", "find-generic-password", "-s", "app.constraintnative.claude", "-a", "api-key", "-w"],
        capture_output=True,
        timeout=120,
    )
    if secret.returncode or not secret.stdout.strip():
        raise ValueError("Save your Anthropic API key in Permissions and allow Keychain access.")
    os.environ.update(
        ANTHROPIC_API_KEY=secret.stdout.decode().strip(), CNA_ENABLE_LIVE_CLAUDE="1", CNA_CLAUDE_EXECUTABLE=executable
    )
    folder = home() / uuid.uuid4().hex
    folder.mkdir(mode=0o700)
    with exclusive(folder):
        status(folder, "starting")
        try:
            run_session(folder, snapshot)
        except BaseException:
            status(folder, "incomplete")
            raise
        finally:
            os.environ.pop("ANTHROPIC_API_KEY", None)


def run_session(folder, snapshot):
    store = AuditStore(folder / "events.db")
    store.snapshot = snapshot
    gateway = ProtectedGateway(store, Path(__file__).resolve().parents[4])
    request = InteractiveAgentStartRequest(
        workspace=snapshot.profile.root, allowedHosts=snapshot.profile.hosts, canaryDrill=False, useLiveModel=True
    )
    _, setup, command, env = gateway._prepare_interactive_launch("claude", request, attached=True)
    session = setup.session
    process = None
    try:
        if not (
            session.containment
            and session.containment.osSandbox == "macos-sandbox"
            and session.containment.network == "proxy-allowlist"
            and isinstance(setup.broker, ProjectBroker)
        ):
            raise ValueError("Protection could not be confirmed.")
        start_record(store, session.pathKey, snapshot)
        command.extend(
            [
                "--append-system-prompt",
                "Use only the constraint_native MCP project tools. "
                "Start with project_files. Edits are drafts for local review. Never claim an edit has been applied.",
            ]
        )
        process = subprocess.Popen(command, cwd=setup.capsule_workspace, env=env)
        status(folder, "active")
        print(
            "Protected Claude session · project files via the gateway only. Exit Claude to review drafts.", flush=True
        )
        try:
            while process.poll() is None:
                if store.failed.wait(0.25):
                    raise RuntimeError("Recording failed. Stopping the session.")
        except KeyboardInterrupt:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
        live = _InteractiveProcess(session=session, process=process, master_fd=None)
        gateway._finish_interactive_session(live)
        with store._lock:
            store.snapshot = None
            finish(folder, store, session.pathKey, snapshot, process.returncode == 0)
        print("Open Constraint Native to review the session receipt.")
    finally:
        if process and process.poll() is None:
            process.kill()
            process.wait()
        gateway._stop_broker(session.sessionId)
        shutil.rmtree(gateway._session_dir(session.sessionId), ignore_errors=True)
