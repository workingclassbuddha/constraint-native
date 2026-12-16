"""Interactive (PTY) agent sessions: start or attach, input and resize, output, and finishing exactly once."""

from __future__ import annotations

import os
import pty
import shutil
import signal
import struct
import subprocess
import termios
import threading
import fcntl
from datetime import datetime, timezone
from dataclasses import dataclass, replace, field
from pathlib import Path

from ..approvals import approve_immediately, require_approved
from ..schemas import (
    AgentManifest,
    AgentRunProfile,
    AgentSession,
    AgentStatus,
    ContainmentReport,
    InteractiveAgentOutputEvent,
    InteractiveAgentResizeRequest,
    InteractiveAgentSessionResult,
    InteractiveAgentStartRequest,
    PathEvent,
    PathEventType,
)
from .. import agent_sandbox
from ..path_safety import is_env_file
from .environment import _agent_process_env, _redact_text
from .adapters import LaunchContext, adapter_for
from .discovery import _executable_env_var_for_manifest
from .errors import AgentGatewayError
from .launch import LaunchPreview, launch_hosts
from .session_summary import show_session_summary




@dataclass
class _InteractiveProcess:
    session: AgentSession
    process: subprocess.Popen
    master_fd: int | None
    output: list[InteractiveAgentOutputEvent] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    finish_lock: threading.Lock = field(default_factory=threading.Lock)
    finished: bool = False
    finish_done: threading.Event = field(default_factory=threading.Event)

    def append(self, stream: str, text: str) -> InteractiveAgentOutputEvent:
        with self.lock:
            event = InteractiveAgentOutputEvent(sequence=len(self.output) + 1, stream=stream, text=text)
            self.output.append(event)
            return event

    def events_after(self, sequence: int) -> list[InteractiveAgentOutputEvent]:
        with self.lock:
            return [event for event in self.output if event.sequence > sequence]



def _attached_containment_banner(setup) -> str:
    """Describe what actually wraps the agent: the banner must not understate or overstate containment."""
    containment = setup.session.containment
    if containment is not None and containment.osSandbox == "macos-sandbox":
        lines = [
            "macOS sandbox applied. The agent works in a copy. MCP tools go through the Constraint Native gateway.",
        ]
    else:
        lines = ["MCP tools go through the Constraint Native gateway; there is no OS sandbox around the agent (policy-only)."]
    if setup.include_env_files:
        lines.append("Workspace: .env and .env.* included by request. Secrets in these files remain in the saved workspace.")
    else:
        lines.append(f"Workspace: .env and .env.* excluded from the copy ({setup.excluded_env_files} omitted).")
        if not containment or containment.osSandbox != "macos-sandbox":
            lines.append("Without an OS sandbox the agent may read original files directly.")
    if containment and containment.osSandbox == "macos-sandbox" and containment.network == "offline":
        lines.append("Network: offline. Only the local MCP broker is allowed. Cloud models and upstream MCP servers are unavailable.")
    elif setup.egress is None:
        lines.append("Network: open. The agent process can reach any host.")
    elif containment and containment.osSandbox == "macos-sandbox" and containment.network == "proxy-allowlist":
        hosts = ", ".join(setup.egress.allowed_hosts)
        lines.append("Network: macOS enforces the proxy allowlist. Hosts: " + (hosts if hosts.isprintable() else ascii(hosts)))
    else:
        lines.append("Network: advisory proxy only. The agent can still connect directly.")
    return "\n".join(lines)


class InteractiveSessionsMixin:
    """Interactive (PTY) agent sessions: start or attach, input and resize, output, and finishing exactly once."""

    def _preflight_interactive_launch(self, manifest: AgentManifest, request: InteractiveAgentStartRequest) -> LaunchPreview:
        """Refuse a launch that would fail, before any approval, session record or capsule is created."""
        if not manifest.enabled:
            raise AgentGatewayError(f"agent is disabled: {manifest.agentId}")
        if manifest.adapter == "openclaw-gateway":
            raise AgentGatewayError("OpenClaw needs a registered launch command before it can run as an interactive contained session")
        hosts = launch_hosts(request.allowedHosts, request.allowUnsandboxed, offline=request.offline)
        workspace = self._checked_workspace(request.workspace, scan=False)
        excluded: list[Path] = []
        plan = self._workspace_plan(workspace, exclude_env_files=not request.includeEnvFiles, excluded_env=excluded)
        if manifest.adapter == "claude-code-cli" and not request.offline and not os.getenv("ANTHROPIC_API_KEY"):
            raise AgentGatewayError(
                "ANTHROPIC_API_KEY isn't set. Protected Claude Code sessions run in --bare mode, which signs in only "
                "with an API key, not a Claude subscription login. In a terminal, export ANTHROPIC_API_KEY=... and launch "
                "again. The Mac app only sees variables set for apps (launchctl setenv ANTHROPIC_API_KEY ..., then "
                "reopen the app)."
            )

        mac = agent_sandbox.macos_sandbox_expected()
        available = mac and agent_sandbox.sandbox_exec_path() is not None
        if mac and not available and not request.allowUnsandboxed:
            raise AgentGatewayError("macOS sandbox-exec is unavailable. Launch refused unless allowUnsandboxed is explicitly enabled.")
        sandbox = "policy-only"
        if available:
            sandbox = "macOS required" if not request.allowUnsandboxed else "macOS requested, policy-only fallback permitted"
        network = "offline" if request.offline else "open"
        if hosts:
            network = "allowlist required" if available and not request.allowUnsandboxed else "proxy only, enforcement not guaranteed"
        return LaunchPreview(
            agent=manifest.agentId,
            workspace=str(workspace),
            files=sum(entry.kind == "file" for entry in plan),
            links=sum(entry.kind == "link" for entry in plan),
            envFiles=sum(is_env_file(path.name) for path in excluded) + sum(
                entry.kind != "dir" and is_env_file(entry.relative.name) for entry in plan
            ),
            excludedEnvFiles=len(excluded),
            includeEnvFiles=request.includeEnvFiles,
            executableFound=bool(shutil.which(manifest.executable)),
            sandbox=sandbox,
            network=network,
            allowedHosts=hosts,
            nativeTools=adapter_for(manifest.adapter).containment().nativeTools,
        )

    def preview_interactive_session(self, agent_id: str, request: InteractiveAgentStartRequest) -> LaunchPreview:
        manifest = self._manifest_for_agent(agent_id, preview=True)
        return self._preflight_interactive_launch(manifest, request)

    def _prepare_interactive_launch(self, agent_id: str, request: InteractiveAgentStartRequest, *, attached: bool):
        """Both Terminal and PTY launches must enforce the same per-session restrictions."""
        manifest = self._manifest_for_agent(agent_id)
        preview = self._preflight_interactive_launch(manifest, request)
        approval_id = approve_immediately(
            self.store,
            f"agent:{manifest.agentId}",
            "agent.session.start",
            f"Launch {manifest.name} behind the Constraint Native firewall",
            ["agent", "containment", "interactive"],
        ).approvalId
        require_approved(
            self.store,
            f"agent:{manifest.agentId}",
            "agent.session.start",
            approval_id,
            f"Launch {manifest.name} behind the Constraint Native firewall",
            ["agent", "containment", "interactive"],
        )

        profile = AgentRunProfile(
            task=request.task,
            workspace=preview.workspace,
            policy=request.policy,
            approvalId=approval_id,
            useFixtureAgent=False,
            useLiveModel=request.useLiveModel and not request.offline,
            canaryDrill=request.canaryDrill,
        )
        setup = self._prepare_agent_session(
            manifest,
            profile,
            launched_from="terminal" if attached else request.launchedFrom,
            grant_max_calls=1000,
            interactive=True,
            allowed_hosts=preview.allowedHosts,
            offline=request.offline,
            include_env_files=request.includeEnvFiles,
        )

        try:
            setup.private_tmp.mkdir(mode=0o700)
            outer = agent_sandbox.macos_sandbox_expected() and agent_sandbox.sandbox_exec_path() is not None
            command, env = self._interactive_command_and_env(manifest, profile, setup.capsule_workspace, setup.managed_home, setup.managed_config, setup.path_key, setup.grant.grantId, setup.canaries, outer_sandbox=outer, offline=request.offline)
            env.update(dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(setup.private_tmp)))
            if setup.egress is not None:
                env |= setup.egress.client_env()
            command, sandboxed_session = self._apply_agent_sandbox(
                setup, manifest, command, allow_unsandboxed=request.allowUnsandboxed,
                require_network_enforcement=request.offline or request.allowedHosts is not None,
            )
            containment = sandboxed_session.containment
            sandboxed = containment is not None and containment.osSandbox == "macos-sandbox"
            if request.offline and (not sandboxed or containment.network != "offline" or setup.egress is not None):
                raise AgentGatewayError("Could not enforce offline mode. Launch cancelled.")
            if request.allowedHosts is not None and (not sandboxed or containment.network != "proxy-allowlist" or setup.egress is None):
                raise AgentGatewayError("Could not enforce the requested network allowlist. Launch cancelled.")
            if outer and not sandboxed:
                # The command must match the effective sandbox, even after a permitted fallback.
                command = adapter_for(manifest.adapter).interactive_command(LaunchContext(command[0], manifest, setup.capsule_workspace, setup.managed_config, False))
            return manifest, replace(setup, session=sandboxed_session), command, env
        except Exception as exc:
            failed = self._fail_interactive_launch(setup.session, exc)
            if attached:
                show_session_summary(self.store, failed)
            if isinstance(exc, AgentGatewayError):
                raise
            raise AgentGatewayError(f"failed to launch interactive {manifest.name} session: {exc}") from exc

    def start_interactive_session(self, agent_id: str, request: InteractiveAgentStartRequest) -> InteractiveAgentSessionResult:
        manifest, setup, command, env = self._prepare_interactive_launch(agent_id, request, attached=False)
        try:
            process, master_fd = self._spawn_interactive_process(command, setup.capsule_workspace, env, request.rows, request.cols)
        except Exception as exc:
            self._fail_interactive_launch(setup.session, exc)
            if isinstance(exc, AgentGatewayError):
                raise
            raise AgentGatewayError(f"failed to launch interactive {manifest.name} session: {exc}") from exc
        live = _InteractiveProcess(session=setup.session, process=process, master_fd=master_fd)
        live.append("system", f"Protected {manifest.name} session started in {setup.capsule_workspace}\n{_attached_containment_banner(setup)}\n")
        self._interactive[setup.session.sessionId] = live
        self._start_output_readers(live)
        return InteractiveAgentSessionResult(session=setup.session, output=live.events_after(0))

    def run_attached_interactive_session(self, agent_id: str, request: InteractiveAgentStartRequest) -> AgentSession:
        manifest, setup, command, env = self._prepare_interactive_launch(agent_id, request, attached=True)
        print(f"Starting protected {manifest.name} session...", flush=True)
        source = str(setup.workspace)
        print("Source workspace: " + (source if source.isprintable() else ascii(source)), flush=True)
        print(f"Capsule workspace: {setup.capsule_workspace}", flush=True)
        print("The agent starts in a copy of your workspace (the capsule). Use it normally below.", flush=True)
        print(_attached_containment_banner(setup), flush=True)
        try:
            process = subprocess.Popen(command, cwd=str(setup.capsule_workspace), env=env)
        except Exception as exc:
            failed = self._fail_interactive_launch(setup.session, exc)
            show_session_summary(self.store, failed)
            if isinstance(exc, AgentGatewayError):
                raise
            raise AgentGatewayError(f"failed to launch interactive {manifest.name} session: {exc}") from exc
        print(f"Protected {manifest.name} session started: {setup.session.sessionId}", flush=True)
        attached = _InteractiveProcess(session=setup.session, process=process, master_fd=None)
        try:
            process.wait()
        except KeyboardInterrupt:
            if process.poll() is None:
                process.terminate()
            process.wait()
        self._finish_interactive_session(attached)
        show_session_summary(self.store, attached.session)
        if attached.session.exitCode not in (0, None):
            if request.offline:
                print("Offline sessions cannot reach a model provider. Use a local program that can run without a network connection.", flush=True)
            else:
                print("If this was an auth/provider error, re-authenticate that agent and launch again.", flush=True)
        return attached.session

    def send_interactive_input(self, session_id: str, text: str) -> InteractiveAgentSessionResult:
        live = self._require_interactive(session_id)
        if live.master_fd is not None:
            os.write(live.master_fd, text.encode("utf-8", errors="replace"))
        elif live.process.stdin:
            live.process.stdin.write(text)
            live.process.stdin.flush()
        return self.interactive_session_result(session_id)

    def resize_interactive_session(self, session_id: str, request: InteractiveAgentResizeRequest) -> InteractiveAgentSessionResult:
        live = self._require_interactive(session_id)
        if live.master_fd is not None:
            try:
                fcntl.ioctl(live.master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", request.rows, request.cols, 0, 0))
            except OSError:
                pass
        return self.interactive_session_result(session_id)

    def stop_interactive_session(self, session_id: str) -> InteractiveAgentSessionResult:
        live = self._require_interactive(session_id)
        if live.process.poll() is None:
            try:
                os.killpg(live.process.pid, signal.SIGTERM)
            except OSError:
                live.process.terminate()
            try:
                live.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(live.process.pid, signal.SIGKILL)
                except OSError:
                    live.process.kill()
        self._finish_interactive_session(live)
        return self.interactive_session_result(session_id)

    def interactive_session_result(self, session_id: str) -> InteractiveAgentSessionResult:
        live = self._interactive.get(session_id)
        session = live.session if live else self.get_session(session_id)
        if live and live.process.poll() is not None and session.status == AgentStatus.RUNNING:
            self._finish_interactive_session(live)
            session = live.session
        session = self._display_session(session, attached=live is not None)
        blast = None
        try:
            if session.status != AgentStatus.RUNNING:
                blast = self.blast_radius(session.sessionId)
        except Exception:
            blast = None
        return InteractiveAgentSessionResult(session=session, output=live.events_after(0) if live else [], blastRadius=blast)

    def interactive_output_after(self, session_id: str, sequence: int) -> list[InteractiveAgentOutputEvent]:
        live = self._require_interactive(session_id)
        if live.process.poll() is not None and live.session.status == AgentStatus.RUNNING:
            self._finish_interactive_session(live)
        return live.events_after(sequence)

    def _interactive_command_and_env(
        self,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        capsule_workspace: Path,
        managed_home: Path | None,
        managed_config: Path | None,
        path_key: str,
        grant_id: str,
        canaries: dict[str, str],
        outer_sandbox: bool = False,
        offline: bool = False,
    ) -> tuple[list[str], dict[str, str]]:
        executable = shutil.which(manifest.executable) if not Path(manifest.executable).is_absolute() else manifest.executable
        if not executable:
            env_var = _executable_env_var_for_manifest(manifest)
            how = f"set {env_var} to its path" if env_var.startswith("CNA_") else "register it again with --executable PATH"
            raise AgentGatewayError(f"agent executable not found: {manifest.executable}. Install {manifest.name}, or {how}.")
        adapter = adapter_for(manifest.adapter)
        adapter.require_live_flag(manifest)
        command = adapter.interactive_command(LaunchContext(str(executable), manifest, capsule_workspace, managed_config, outer_sandbox))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
            "TERM": os.environ.get("TERM", "xterm-256color"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "PYTHONPATH": str((self.workspace_root / "services" / "runtime").resolve()),
        }
        if managed_home:
            env.update(adapter.home_env(managed_home))
        env = _agent_process_env(env, canaries)
        if not offline:
            env.update(adapter.agent_credentials())
        return command, env

    def _spawn_interactive_process(self, command: list[str], cwd: Path, env: dict[str, str], rows: int, cols: int) -> tuple[subprocess.Popen, int | None]:
        if os.name == "posix":
            master_fd, slave_fd = pty.openpty()
            try:
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            except OSError:
                pass
            process = subprocess.Popen(
                command,
                cwd=str(cwd),
                env=env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                text=False,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            return process, master_fd
        process = subprocess.Popen(command, cwd=str(cwd), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        return process, None

    def _start_output_readers(self, live: _InteractiveProcess) -> None:
        if live.master_fd is not None:
            def read_pty() -> None:
                while True:
                    try:
                        chunk = os.read(live.master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    live.append("stdout", chunk.decode("utf-8", errors="replace"))
                # EOF can arrive before the child exits; wait so completion cannot be missed.
                live.process.wait()
                if live.session.status == AgentStatus.RUNNING:
                    self._finish_interactive_session(live)

            threading.Thread(target=read_pty, daemon=True).start()
            return

        def read_pipe(stream_name: str, pipe) -> None:
            if pipe is None:
                return
            for line in pipe:
                live.append(stream_name, line)
            # A pipe may close while the child is still exiting, just like the PTY.
            live.process.wait()
            if live.session.status == AgentStatus.RUNNING:
                self._finish_interactive_session(live)

        threading.Thread(target=read_pipe, args=("stdout", live.process.stdout), daemon=True).start()
        threading.Thread(target=read_pipe, args=("stderr", live.process.stderr), daemon=True).start()

    def _finish_interactive_session(self, live: _InteractiveProcess) -> None:
        # Exactly once: the output reader, stop and result polling can all get here, sometimes at the same moment.
        # Without this a stop after exit signed a second report and shutdown event into the proof.
        # Later callers wait for that one finish to complete, so they never see a half-finished session.
        with live.finish_lock:
            claimed = not live.finished
            live.finished = True
        if not claimed:
            live.finish_done.wait(timeout=15)
            return
        try:
            self._finish_interactive_session_once(live)
        finally:
            live.finish_done.set()

    def _finish_interactive_session_once(self, live: _InteractiveProcess) -> None:
        self._stop_interactive_services(live.session)
        private_tmp = str(Path(live.session.capsulePath).parent / "tmp")
        return_code = live.process.poll()
        status = AgentStatus.COMPLETED if return_code == 0 else AgentStatus.FAILED
        # Redact before signing: this tail goes into a signed path event and the exported path.json.
        output_text = _redact_text("".join(event.text for event in live.events_after(0))[-24000:], {})
        containment = live.session.containment
        sandboxed = bool(containment and containment.osSandbox == "macos-sandbox")
        network = containment.network if containment else "unrestricted"
        report = ContainmentReport(
            mode="macos-sandbox" if sandboxed else "policy-only",
            enforced=sandboxed,
            readContainment="home-and-repo-denied" if sandboxed else "policy-only",
            sandboxProfileId=agent_sandbox.PROFILE_VERSION if sandboxed else None,
            compatibilityGrants=[],
            capsulePath=live.session.capsulePath,
            allowedReadPaths=[live.session.capsulePath, private_tmp],
            allowedWritePaths=[live.session.capsulePath, private_tmp] + ([live.session.managedHomePath] if live.session.managedHomePath else []),
            # This describes the process, independently of restrictions on its built-in tools.
            networkAllowed=not (sandboxed and network in {"proxy-allowlist", "offline"}),
            deniedActions=[],
            reason=(
                "macOS agent sandbox: reads of the original project, home and shared temp files restricted. "
                "Writes limited to the workspace copy, session home, private temp and devices. "
                "MCP tool calls go through the Constraint Native gateway."
                if sandboxed
                else "policy-only: no OS sandbox wraps the agent process. MCP tool calls go through the Constraint Native gateway; "
                "the agent's own built-in tools (if its adapter leaves any enabled) are not intercepted."
            ),
        )
        self.store.append_path_event(
            PathEvent(
                runId=live.session.pathKey,
                sequence=self.store.next_path_sequence(live.session.pathKey),
                type=PathEventType.CONTAINMENT,
                subject=f"agent:{live.session.agentId}",
                action="interactive:containment:report",
                data=report.model_dump(mode="json", by_alias=True) | {"stdoutTail": output_text, "exitCode": return_code},
            )
        )
        self.store.append_path_event(
            PathEvent(
                runId=live.session.pathKey,
                sequence=self.store.next_path_sequence(live.session.pathKey),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{live.session.agentId}",
                action="interactive:shutdown",
                data={"status": status.value if hasattr(status, "value") else str(status), "exitCode": return_code},
            )
        )
        live.session = live.session.model_copy(
            update={
                "status": status,
                "displayStatus": "finished" if status == AgentStatus.COMPLETED else "failed",
                "completedAt": datetime.now(timezone.utc),
                "containmentReport": report,
                "exitCode": return_code,
                "stdoutTail": output_text,
            }
        )
        self.store.save_agent_session(live.session)
        live.append("system", f"\nSession exited with code {return_code}.\n")
        if live.master_fd is not None:
            try:
                os.close(live.master_fd)
            except OSError:
                pass
            live.master_fd = None

    def _stop_interactive_services(self, session: AgentSession) -> None:
        self._stop_broker(session.sessionId)
        # Never follow a path supplied by the agent or reuse the workspace for temporary files.
        shutil.rmtree(self._session_dir(session.sessionId) / "tmp", ignore_errors=True)

    def _fail_interactive_launch(self, session: AgentSession, error: Exception) -> AgentSession:
        self._stop_interactive_services(session)
        error_text = str(error) or error.__class__.__name__
        report = ContainmentReport(
            mode="policy-only",
            enforced=False,
            readContainment="policy-only",
            compatibilityGrants=[],
            capsulePath=session.capsulePath,
            allowedReadPaths=[session.capsulePath],
            allowedWritePaths=[session.capsulePath, str(self.workspace_root / ".cna")],
            networkAllowed=False,
            deniedActions=["interactive:process:start"],
            reason=f"interactive session failed before the agent process started: {error_text}",
        )
        self.store.append_path_event(
            PathEvent(
                runId=session.pathKey,
                sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{session.agentId}",
                action="interactive:launch_failed",
                data={"error": error_text},
            )
        )
        failed = session.model_copy(
            update={
                "status": AgentStatus.FAILED,
                "displayStatus": "failed",
                "completedAt": datetime.now(timezone.utc),
                "containmentReport": report,
                "stdoutTail": error_text,
            }
        )
        self.store.save_agent_session(failed)
        return failed

    def _require_interactive(self, session_id: str) -> _InteractiveProcess:
        live = self._interactive.get(session_id)
        if live is None:
            raise AgentGatewayError(f"interactive session is not attached: {session_id}")
        return live

