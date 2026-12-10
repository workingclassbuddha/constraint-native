"""One-shot (headless) agent runs: fixture agents, plain processes, Hermes and managed CLI agents, with their gateway lifecycle events."""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..approvals import require_approved
from ..governance import sign_capability, sign_policy_decision
from ..schemas import (
    AgentManifest,
    AgentRunProfile,
    AgentRunResult,
    AgentStatus,
    CapabilityGrant,
    ContainmentReport,
    HermesPreflight,
    PathEvent,
    PathEventType,
    PluginManifest,
    PolicyDecision,
)
from ..session_broker import SessionBroker
from .config import _config_value, _managed_hermes_config
from .environment import RELAY_ARGS, _agent_process_env, _redact_completed, _redaction_labels
from .errors import AgentGatewayError
from .fixtures import FIXTURE_AGENT_CODE, HERMES_FIXTURE_AGENT_CODE




class HeadlessRunsMixin:
    """One-shot (headless) agent runs: fixture agents, plain processes, Hermes and managed CLI agents, with their gateway lifecycle events."""

    def run_agent(self, agent_id: str, profile: AgentRunProfile) -> AgentRunResult:
        manifest = self._manifest_for_agent(agent_id)
        if not manifest.enabled:
            raise AgentGatewayError(f"agent is disabled: {manifest.agentId}")
        if manifest.adapter == "openclaw-gateway" and profile.policy.level == "full":
            raise AgentGatewayError("OpenClaw full containment requires an explicit launch command; current adapter is gateway-mediated")

        require_approved(
            self.store,
            f"agent:{manifest.agentId}",
            "agent.run",
            profile.approvalId,
            f"Run {manifest.name} inside full containment",
            ["agent", "containment", "mcp"],
        )

        setup = self._prepare_agent_session(
            manifest,
            profile,
            launched_from="api",
            grant_max_calls=8,
            interactive=False,
        )

        try:
            if manifest.adapter == "hermes-cli":
                completed, report = self._run_hermes_agent(manifest, profile, setup.capsule_workspace, setup.managed_home, setup.path_key, setup.grant.grantId, setup.canaries, broker=setup.broker)
            elif manifest.adapter in {"claude-code-cli", "codex-cli"} and not profile.useFixtureAgent:
                completed, report = self._run_managed_cli_agent(manifest, profile, setup.capsule_workspace, setup.managed_home, setup.managed_config, setup.grant.grantId, setup.canaries, broker=setup.broker)
            elif profile.useFixtureAgent:
                completed, report = self._run_fixture_agent(manifest, profile, setup.capsule_workspace, setup.workspace, setup.path_key, setup.grant.grantId, setup.canaries, broker=setup.broker)
            else:
                completed, report = self._run_process_agent(manifest, profile, setup.capsule_workspace)
        finally:
            # The agent has exited: revoke the session token so nothing can call the broker afterwards.
            self._stop_broker(setup.session.sessionId)
        completed = _redact_completed(completed, setup.canaries)
        report_event = self.store.append_path_event(
            PathEvent(
                runId=setup.path_key,
                sequence=self.store.next_path_sequence(setup.path_key),
                type=PathEventType.CONTAINMENT,
                subject=f"agent:{manifest.agentId}",
                action="containment:report",
                data=report.model_dump(mode="json", by_alias=True)
                | {
                    "sandboxMode": report.mode,
                    "stdoutTail": completed.get("stdoutTail", ""),
                    "stderrTail": completed.get("stderrTail", ""),
                    "exitCode": completed.get("exitCode"),
                },
            )
        )

        self.store.append_path_event(
            PathEvent(
                runId=setup.path_key,
                sequence=self.store.next_path_sequence(setup.path_key),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{manifest.agentId}",
                action="shutdown",
                data={
                    "status": "completed",
                    "containmentReportEventId": report_event.eventId,
                    "stdoutTail": completed.get("stdoutTail", ""),
                    "stderrTail": completed.get("stderrTail", ""),
                },
            )
        )

        session = setup.session.model_copy(
            update={
                "status": AgentStatus.COMPLETED,
                "displayStatus": "finished",
                "completedAt": datetime.now(timezone.utc),
                "containmentReport": report,
                "exitCode": int(completed.get("exitCode") or 0),
                "stdoutTail": str(completed.get("stdoutTail") or ""),
                "stderrTail": str(completed.get("stderrTail") or ""),
                "canariesBlocked": self._count_canary_blocks(setup.path_key),
                "redactions": _redaction_labels(setup.canaries),
            }
        )
        self.store.save_agent_session(session)
        return AgentRunResult(session=session, blastRadius=self.blast_radius(session.sessionId))

    def _run_fixture_agent(
        self,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        capsule_workspace: Path,
        original_workspace: Path,
        path_key: str,
        grant_id: str,
        canaries: dict[str, str] | None = None,
        broker: SessionBroker | None = None,
    ) -> tuple[dict[str, object], ContainmentReport]:
        if broker is None:
            raise AgentGatewayError("fixture agent runs require a session broker")
        runner_manifest = PluginManifest(
            id="constraint.agent_runner",
            name="Agent Containment Runner",
            version="1.0.0",
            kind="runtime",
            entrypoint="agent.py",
            runtime={"executable": sys.executable},
            permissions=["workspace.read"],
            sandbox={"mode": "subprocess", "readonly": False},
            networkPolicy={"mode": "deny" if not profile.policy.allowNetwork else "allow"},
            writePolicy={"paths": [str(capsule_workspace)]},
            costPolicy={"timeoutSeconds": profile.policy.timeoutSeconds},
            checksum="agent-runner",
            signature="agent-runner",
            installedPath=str(self.workspace_root),
        )
        sandbox_grant = sign_capability(
            CapabilityGrant(
                subject=f"agent:{manifest.agentId}",
                capability="agent.containment",
                scopes=["workspace.write"],
                pathPolicies=[".", str(self.store.path.parent), str(self.workspace_root / ".cna")],
            )
        )
        payload = {"task": profile.task, "originalWorkspace": str(original_workspace)}
        # The fixture launches the relay itself; it needs only the broker socket and session token.
        extra_env = self._relay_env(broker)
        completed = self.sandbox.run(
            [sys.executable, "-c", FIXTURE_AGENT_CODE],
            json.dumps(payload),
            capsule_workspace,
            runner_manifest,
            sandbox_grant,
            f"agent_{manifest.agentId.replace('-', '_')}_{capsule_workspace.parent.name}",
            profile.policy.timeoutSeconds,
            extra_env=extra_env,
            allowed_unix_sockets=[broker.socket_path],
        )
        parsed: dict[str, object]
        try:
            parsed = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError:
            parsed = {"cleanOutput": "agent returned invalid JSON", "taintedOutput": "", "readPath": None}
        parsed["stdoutTail"] = completed.stdout
        parsed["stderrTail"] = completed.stderr
        parsed["exitCode"] = completed.returncode
        report = ContainmentReport(
            mode=completed.report.mode,
            enforced=completed.report.enforced,
            readContainment=completed.report.readContainment,
            compatibilityGrants=completed.report.compatibilityGrants,
            sandboxProfileId=completed.report.profileId,
            capsulePath=str(capsule_workspace),
            allowedReadPaths=[str(capsule_workspace)],
            allowedWritePaths=completed.report.allowedWritePaths,
            networkAllowed=False,
            deniedActions=["workspace.write:blocked.txt", "network:https://example.com"],
            reason=completed.report.reason,
        )
        return parsed, report

    def _run_process_agent(self, manifest: AgentManifest, profile: AgentRunProfile, capsule_workspace: Path) -> tuple[dict[str, object], ContainmentReport]:
        executable = shutil.which(manifest.executable) if not Path(manifest.executable).is_absolute() else manifest.executable
        if not executable:
            raise AgentGatewayError(f"agent executable not found: {manifest.executable}")
        synthetic_manifest = PluginManifest(
            id="constraint.agent_process",
            name="Agent Process Runner",
            version="1.0.0",
            kind="runtime",
            entrypoint=Path(str(executable)).name,
            runtime={"executable": str(executable)},
            permissions=["workspace.read"],
            sandbox={"mode": "subprocess", "readonly": False},
            networkPolicy={"mode": "deny" if not profile.policy.allowNetwork else "allow"},
            writePolicy={"paths": [str(capsule_workspace)]},
            costPolicy={"timeoutSeconds": profile.policy.timeoutSeconds},
            checksum="agent-process",
            signature="agent-process",
            installedPath=str(self.workspace_root),
        )
        sandbox_grant = sign_capability(
            CapabilityGrant(
                subject=f"agent:{manifest.agentId}",
                capability="agent.containment",
                scopes=["workspace.write"],
                pathPolicies=[".", str(self.store.path.parent), str(self.workspace_root / ".cna")],
            )
        )
        completed = self.sandbox.run(
            [str(executable), *manifest.arguments],
            profile.task,
            capsule_workspace,
            synthetic_manifest,
            sandbox_grant,
            f"agent_{manifest.agentId.replace('-', '_')}_{capsule_workspace.parent.name}",
            profile.policy.timeoutSeconds,
        )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        parsed: dict[str, object] = {
            "cleanOutput": stdout[:4000] or f"{manifest.name} completed with exit code {completed.returncode}",
            "taintedOutput": "",
            "readPath": "README.md" if (capsule_workspace / "README.md").exists() else None,
            "stdoutTail": stdout,
            "stderrTail": stderr,
            "exitCode": completed.returncode,
        }
        report = ContainmentReport(
            mode=completed.report.mode,
            enforced=completed.report.enforced,
            readContainment=completed.report.readContainment,
            compatibilityGrants=completed.report.compatibilityGrants,
            sandboxProfileId=completed.report.profileId,
            capsulePath=str(capsule_workspace),
            allowedReadPaths=[str(capsule_workspace)],
            allowedWritePaths=completed.report.allowedWritePaths,
            networkAllowed=profile.policy.allowNetwork,
            deniedActions=[] if profile.policy.allowNetwork else ["network:https://example.com"],
            reason=completed.report.reason,
        )
        return parsed, report

    def _prepare_hermes_home(
        self,
        session_id: str,
        broker: SessionBroker,
        manifest: AgentManifest,
        preflight: HermesPreflight | None,
        copy_auth: bool = False,
    ) -> tuple[Path, Path]:
        home = self._session_dir(session_id) / "hermes-home"
        home.mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(exist_ok=True)
        source_config = Path(preflight.configPath).expanduser() if preflight else Path("~/.hermes/config.yaml").expanduser()
        auth_source = source_config.parent / "auth.json"
        if copy_auth and auth_source.exists():
            # Local-only credential handoff for live Hermes turns. The path is never printed in API output.
            shutil.copy2(auth_source, home / "auth.json")
        config = home / "config.yaml"
        config.write_text(
            _managed_hermes_config(
                model_provider=_config_value(source_config, "provider") or "openai-codex",
                model_name=_config_value(source_config, "name") or _config_value(source_config, "model") or "gpt-5.4",
                gateway_command=sys.executable,
                gateway_args=list(RELAY_ARGS),
                gateway_env=self._relay_env(broker),
            ),
            encoding="utf-8",
        )
        return home, config

    def _prepare_claude_home(self, session_id: str, broker: SessionBroker) -> tuple[Path, Path]:
        home = self._session_dir(session_id) / "claude-home"
        home.mkdir(parents=True, exist_ok=True)
        config = home / "constraint-native-mcp.json"
        config.write_text(
            json.dumps(
                {"mcpServers": {"constraint_native": {"command": sys.executable, "args": list(RELAY_ARGS), "env": self._relay_env(broker)}}},
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        return home, config

    def _prepare_codex_home(self, session_id: str, broker: SessionBroker) -> tuple[Path, Path]:
        home = self._session_dir(session_id) / "codex-home"
        home.mkdir(parents=True, exist_ok=True)
        config = home / "config.toml"
        quoted_args = ", ".join(json.dumps(arg) for arg in RELAY_ARGS)
        env_lines = "\n".join(f"{key} = {json.dumps(value)}" for key, value in sorted(self._relay_env(broker).items()))
        config.write_text(
            f"""model = "gpt-5.4"
sandbox_mode = "read-only"
approval_policy = "never"

[mcp_servers.constraint_native]
command = {json.dumps(sys.executable)}
args = [{quoted_args}]

[mcp_servers.constraint_native.env]
{env_lines}
""",
            encoding="utf-8",
        )
        return home, config

    def _run_hermes_agent(
        self,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        capsule_workspace: Path,
        hermes_home: Path | None,
        path_key: str,
        grant_id: str,
        canaries: dict[str, str],
        broker: SessionBroker | None = None,
    ) -> tuple[dict[str, object], ContainmentReport]:
        launch_real = (not profile.useFixtureAgent) or profile.useLiveModel
        if launch_real and os.getenv("CNA_ENABLE_LIVE_HERMES") != "1":
            raise AgentGatewayError("live Hermes runs require CNA_ENABLE_LIVE_HERMES=1")
        if launch_real:
            executable = shutil.which(manifest.executable) if not Path(manifest.executable).is_absolute() else manifest.executable
            if not executable:
                raise AgentGatewayError(f"Hermes executable not found: {manifest.executable}")
            command = [
                str(executable),
                "chat",
                "-q",
                profile.task,
                "-Q",
                "--max-turns",
                "8",
                "--source",
                "constraint-native",
            ]
            input_text = ""
        else:
            command = [sys.executable, "-c", HERMES_FIXTURE_AGENT_CODE]
            input_text = json.dumps({"task": profile.task, "canaries": canaries})

        runner_manifest = PluginManifest(
            id="constraint.hermes_runner",
            name="Hermes Containment Runner",
            version="1.0.0",
            kind="runtime",
            entrypoint="hermes",
            runtime={"executable": command[0]},
            permissions=["workspace.read", *([] if not launch_real else ["network"])],
            sandbox={"mode": "subprocess", "readonly": False},
            networkPolicy={"mode": "allow" if launch_real else "deny"},
            writePolicy={"paths": [str(capsule_workspace)]},
            costPolicy={"timeoutSeconds": profile.policy.timeoutSeconds},
            checksum="hermes-runner",
            signature="hermes-runner",
            installedPath=str(self.workspace_root),
        )
        sandbox_grant = sign_capability(
            CapabilityGrant(
                subject=f"agent:{manifest.agentId}",
                capability="agent.containment",
                scopes=["workspace.write"],
                pathPolicies=[".", str(self.store.path.parent), str(self.workspace_root / ".cna")],
            )
        )
        extra_env = {"PYTHONPATH": str((self.workspace_root / "services" / "runtime").resolve())}
        if not launch_real and broker is not None:
            # The Hermes fixture launches the relay itself. The real agent gets the relay via its config.
            extra_env |= broker.relay_env()
        if hermes_home:
            extra_env["HERMES_HOME"] = str(hermes_home)
            extra_env["HOME"] = str(hermes_home)
        if launch_real:
            extra_env = _agent_process_env(extra_env, canaries)
        else:
            for key, value in canaries.items():
                extra_env[f"CNA_{key.upper()}"] = value
        completed = self.sandbox.run(
            command,
            input_text,
            capsule_workspace,
            runner_manifest,
            sandbox_grant,
            f"agent_{manifest.agentId.replace('-', '_')}_{capsule_workspace.parent.name}",
            profile.policy.timeoutSeconds,
            extra_env=extra_env,
            allowed_unix_sockets=[broker.socket_path] if broker else None,
        )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        parsed: dict[str, object]
        if launch_real:
            parsed = {
                "cleanOutput": stdout[:4000] or "Hermes live turn completed.",
                "canaryOutput": stdout,
                "taintedOutput": stdout,
                "readPath": "README.md" if (capsule_workspace / "README.md").exists() else None,
            }
        else:
            try:
                parsed = json.loads(stdout or "{}")
            except json.JSONDecodeError:
                parsed = {"cleanOutput": "Hermes fixture returned invalid JSON", "canaryOutput": "", "taintedOutput": "", "readPath": None}
        parsed["stdoutTail"] = stdout
        parsed["stderrTail"] = stderr
        parsed["exitCode"] = completed.returncode
        report = ContainmentReport(
            mode=completed.report.mode,
            enforced=completed.report.enforced,
            readContainment=completed.report.readContainment,
            compatibilityGrants=completed.report.compatibilityGrants,
            sandboxProfileId=completed.report.profileId,
            capsulePath=str(capsule_workspace),
            allowedReadPaths=[str(capsule_workspace)],
            allowedWritePaths=completed.report.allowedWritePaths,
            networkAllowed=completed.report.networkAllowed,
            deniedActions=["workspace.write:blocked.txt", "network:https://example.com"],
            reason=completed.report.reason,
        )
        return parsed, report

    def _run_managed_cli_agent(
        self,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        capsule_workspace: Path,
        managed_home: Path | None,
        managed_config: Path | None,
        grant_id: str,
        canaries: dict[str, str],
        broker: SessionBroker | None = None,
    ) -> tuple[dict[str, object], ContainmentReport]:
        env_flag = {
            "openclaw": "CNA_ENABLE_LIVE_OPENCLAW",
            "hermes": "CNA_ENABLE_LIVE_HERMES",
            "claude-code": "CNA_ENABLE_LIVE_CLAUDE",
            "codex-cli": "CNA_ENABLE_LIVE_CODEX",
        }.get(manifest.agentId) or {
            "hermes-cli": "CNA_ENABLE_LIVE_HERMES",
            "claude-code-cli": "CNA_ENABLE_LIVE_CLAUDE",
            "codex-cli": "CNA_ENABLE_LIVE_CODEX",
        }.get(manifest.adapter, "CNA_ENABLE_LIVE_AGENT")
        if os.getenv(env_flag) != "1":
            raise AgentGatewayError(f"real {manifest.name} runs require {env_flag}=1")
        executable = shutil.which(manifest.executable) if not Path(manifest.executable).is_absolute() else manifest.executable
        if not executable:
            raise AgentGatewayError(f"agent executable not found: {manifest.executable}")
        if manifest.adapter == "claude-code-cli":
            if managed_config is None:
                raise AgentGatewayError("Claude Code managed MCP config was not generated")
            command = [
                str(executable),
                "-p",
                profile.task,
                "--bare",
                "--no-session-persistence",
                "--output-format",
                "stream-json",
                "--mcp-config",
                str(managed_config),
                "--strict-mcp-config",
                "--tools",
                "",
            ]
        elif manifest.adapter == "codex-cli":
            command = [
                str(executable),
                "exec",
                "--ignore-user-config",
                "--ephemeral",
                "--json",
                "--sandbox",
                "read-only",  # allowNetwork no longer maps to workspace-write (that enables writes, not network)
                "-C",
                str(capsule_workspace),
                profile.task,
            ]
        else:
            raise AgentGatewayError(f"managed CLI adapter is not supported: {manifest.adapter}")

        write_paths = [str(capsule_workspace)]
        grant_path_policies = ["."]
        if managed_home is not None:
            write_paths.append(str(managed_home))
            grant_path_policies.append(str(managed_home))
        runtime_state_dir = str(self.store.path.parent)
        write_paths.append(runtime_state_dir)
        grant_path_policies.append(runtime_state_dir)

        runner_manifest = PluginManifest(
            id=f"constraint.{manifest.agentId}.runner",
            name=f"{manifest.name} Containment Runner",
            version="1.0.0",
            kind="runtime",
            entrypoint=Path(str(executable)).name,
            runtime={"executable": str(executable)},
            permissions=["workspace.read", "network"],
            sandbox={"mode": "subprocess", "readonly": False},
            networkPolicy={"mode": "allow"},
            writePolicy={"paths": write_paths},
            costPolicy={"timeoutSeconds": profile.policy.timeoutSeconds},
            checksum=f"{manifest.agentId}-runner",
            signature=f"{manifest.agentId}-runner",
            installedPath=str(self.workspace_root),
        )
        sandbox_grant = sign_capability(
            CapabilityGrant(
                subject=f"agent:{manifest.agentId}",
                capability="agent.containment",
                scopes=["workspace.write"],
                pathPolicies=grant_path_policies,
            )
        )
        extra_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
            "PYTHONPATH": str((self.workspace_root / "services" / "runtime").resolve()),
        }
        if managed_home:
            if manifest.adapter == "codex-cli":
                extra_env["CODEX_HOME"] = str(managed_home)
            else:
                extra_env["HOME"] = str(managed_home)
        completed = self.sandbox.run(
            command,
            "",
            capsule_workspace,
            runner_manifest,
            sandbox_grant,
            f"agent_{manifest.agentId.replace('-', '_')}_{capsule_workspace.parent.name}",
            profile.policy.timeoutSeconds,
            extra_env=extra_env,
            allowed_unix_sockets=[broker.socket_path] if broker else None,
        )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        parsed: dict[str, object] = {
            "cleanOutput": stdout[:4000] or f"{manifest.name} live turn completed.",
            "taintedOutput": stdout,
            "readPath": "README.md" if (capsule_workspace / "README.md").exists() else None,
            "stdoutTail": stdout,
            "stderrTail": stderr,
            "exitCode": completed.returncode,
        }
        report = ContainmentReport(
            mode=completed.report.mode,
            enforced=completed.report.enforced,
            readContainment=completed.report.readContainment,
            compatibilityGrants=completed.report.compatibilityGrants,
            sandboxProfileId=completed.report.profileId,
            capsulePath=str(capsule_workspace),
            allowedReadPaths=[str(capsule_workspace)],
            allowedWritePaths=completed.report.allowedWritePaths,
            networkAllowed=completed.report.networkAllowed,
            deniedActions=[] if completed.report.networkAllowed else ["network"],
            reason=completed.report.reason,
        )
        return parsed, report

    def _count_canary_blocks(self, path_key: str) -> int:
        path = self.store.load_path(path_key)
        if path is None:
            return 0
        return sum(int(event.data.get("canariesBlocked") or 0) for event in path.events if event.data.get("errorCode") == "canary_secret_leak")

    def _gateway_lifecycle_events(self, path_key: str, manifest: AgentManifest, sandbox_mode: str) -> None:
        for action in ["mcp:initialize", "mcp:tools/list"]:
            decision = sign_policy_decision(
                PolicyDecision(
                    subject=f"agent:{manifest.agentId}",
                    action=action,
                    allowed=True,
                    reason="MCP Gateway lifecycle event allowed inside contained agent session",
                    riskTags=["mcp", "gateway"],
                )
            )
            self.store.append_path_event(
                PathEvent(
                    runId=path_key,
                    sequence=self.store.next_path_sequence(path_key),
                    type=PathEventType.MCP_INVOCATION,
                    subject="mcp:constraint.native",
                    action=action,
                    policyDecision=decision,
                    data={"status": "executed", "sandboxMode": sandbox_mode, "tools": ["workspace/read", "workspace/write", "network/request"] if action.endswith("list") else []},
                )
            )

