"""The attended Mac launch uses the existing managed agent adapters, broker and proxy."""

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
from .workspace import PROVIDERS, Snapshot


INSTRUCTIONS = (
    "Use only the constraint_native MCP project tools. Start with project_files. "
    "Edits are drafts for local review. Never claim an edit has been applied."
)

CODEX_SETTINGS = f'''model_provider = "protected_openai"
web_search = "disabled"
developer_instructions = "{INSTRUCTIONS}"
check_for_update_on_startup = false
'''
CODEX_PROVIDER = """
[model_providers.protected_openai]
name = "OpenAI"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"

[features]
shell_tool = false
unified_exec = false
shell_snapshot = false
"""


class ProtectedGateway(AgentGateway):
    broker_type = ProjectBroker
    proxy_type = ProjectProxy
    restricted_reads = True

    def _prepare_codex_home(self, session_id, broker):
        home, config = super()._prepare_codex_home(session_id, broker)
        # A dedicated API-key provider avoids copying personal login files, shell
        # settings or unrelated MCP registrations into the protected session.
        config.write_text(CODEX_SETTINGS + config.read_text(encoding="utf-8") + CODEX_PROVIDER, encoding="utf-8")
        return home, config

    def _workspace_plan(self, workspace, **kwargs):
        return [SimpleNamespace(kind="file", relative=Path(name)) for name in self.store.snapshot.files]

    def _prepare_capsule(self, workspace, capsule_workspace, **kwargs):
        # Never expose snapshot or drafts as files to the agent or to children of the relay.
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
    provider = PROVIDERS[profile.agent]
    executable = discovery()[provider.executable]
    if not executable:
        raise ValueError(f"Install {provider.label} first.")
    snapshot = Snapshot(profile)
    if Path(executable).resolve().is_relative_to(Path(profile.root)):
        raise ValueError(f"Install {provider.label} outside the project.")
    secret = subprocess.run(
        [
            "/usr/bin/security",
            "find-generic-password",
            "-s",
            f"app.constraintnative.{provider.executable}",
            "-a",
            "api-key",
            "-w",
        ],
        capture_output=True,
        timeout=120,
    )
    if secret.returncode or not secret.stdout.strip():
        raise ValueError(f"Save your {provider.name} API key in Permissions and allow Keychain access.")
    name = provider.executable.upper()
    os.environ[f"CNA_ENABLE_LIVE_{name}"] = "1"
    os.environ[f"CNA_{name}_EXECUTABLE"] = executable
    os.environ[provider.key] = secret.stdout.decode().strip()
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
            os.environ.pop(provider.key, None)


def run_session(folder, snapshot):
    store = AuditStore(folder / "events.db")
    store.snapshot = snapshot
    gateway = ProtectedGateway(store, Path(__file__).resolve().parents[4])
    request = InteractiveAgentStartRequest(
        workspace=snapshot.profile.root, allowedHosts=snapshot.profile.hosts, canaryDrill=False, useLiveModel=True
    )
    provider = PROVIDERS[snapshot.profile.agent]
    _, setup, command, env = gateway._prepare_interactive_launch(provider.executable, request, attached=True)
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
        if snapshot.profile.agent == "codex-cli":
            # Never inherit an unprotected HOME or use a permissive sandbox fallback.
            command[command.index("--sandbox") + 1] = "read-only"
            command.extend(["--disable", "shell_tool", "--disable", "unified_exec"])
            env["HOME"] = str(setup.managed_home)
            env[provider.key] = os.environ[provider.key]
        else:
            command.extend(["--append-system-prompt", INSTRUCTIONS])
        process = subprocess.Popen(command, cwd=setup.capsule_workspace, env=env)
        status(folder, "active", agent=provider.label)
        print(
            f"Protected {provider.label} session · project files via the gateway only. Exit to review drafts.",
            flush=True,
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
