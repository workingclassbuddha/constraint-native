"""The agent gateway: registry, preflight, prepare, sessions list and blast radius. Launch paths live in the mixins."""

from __future__ import annotations

import difflib
import json
import os
import sys
from pathlib import Path

from ..approvals import approve_immediately, require_approved
from ..mcp_gateway import MCPGateway
from ..sandbox import PluginSandboxRunner
from ..schemas import (
    AgentPrepareRequest,
    AgentBlastRadius,
    AgentManifest,
    AgentPreflight,
    AgentRegisterRequest,
    AgentSession,
    AgentStatus,
    BlockedImpact,
    HermesPreflight,
    PathEvent,
    PathEventType,
    PolicyPresetInstallRequest,
    ManagedProfileResult,
)
from ..policy_presets import install_policy_preset, installed_preset_for_agent
from ..storage import RunStore
from ..containment import adapter_containment
from ..egress import EgressProxy
from ..session_broker import SessionBroker
from .config import _configured_claude_mcp_servers, _configured_codex_mcp_servers, _configured_mcp_servers, _configured_toolsets, _prepared_claude_config, _prepared_codex_config, _prepared_generic_config, _prepared_hermes_config, _prepared_openclaw_config
from .discovery import _agent_id_from_executable, _agent_version, _detect_executable, _executable_found, _http_health, _kind_for_adapter, _latest_agent_path, _launchd_service_running, _managed_profile_prepared, _missing_executable_warning, _normalize_agent_id
from .adapters import adapter_for
from .errors import AgentGatewayError
from .headless import HeadlessRunsMixin
from .interactive import InteractiveSessionsMixin, _InteractiveProcess
from .modes import _containment_mode
from .sessions import SessionSetupMixin




class AgentGateway(SessionSetupMixin, InteractiveSessionsMixin, HeadlessRunsMixin):
    def __init__(self, store: RunStore | None = None, workspace_root: str | Path = ".") -> None:
        self.store = store or RunStore()
        self.workspace_root = Path(workspace_root).resolve()
        # One broker per live session; the runtime is the only signer.
        self._brokers: dict[str, SessionBroker] = {}
        # Opt-in per-session egress proxies, started only when CNA_EGRESS_ALLOW lists hosts.
        self._egress: dict[str, EgressProxy] = {}
        self.sandbox = PluginSandboxRunner(self.workspace_root)
        self.mcp = MCPGateway(self.store)
        self._interactive: dict[str, _InteractiveProcess] = {}

    def list_agents(self) -> list[AgentManifest]:
        self.ensure_codex_agent()
        self.ensure_hermes_agent()
        self.ensure_claude_agent()
        self.ensure_openclaw_agent()
        return self.store.list_agent_manifests()

    def register_agent(self, request: AgentRegisterRequest) -> AgentManifest:
        return self.store.save_agent_manifest(self._build_manifest(request, probe_version=True))

    @staticmethod
    def _build_manifest(request: AgentRegisterRequest, *, probe_version: bool) -> AgentManifest:
        """Plan a launch without executing even the agent's --version command."""
        def version(command: list[str]) -> str | None:
            return _agent_version(command) if probe_version else None

        if request.kind in {"codex", "codex-cli"}:
            executable = request.executable or _detect_executable("codex")
            manifest = AgentManifest(
                agentId=request.agentId or "codex-cli",
                name=request.name or "Codex CLI",
                adapter=request.adapter or "codex-cli",
                executable=executable,
                arguments=request.arguments,
                version=version([executable, "--version"]),
                riskTags=["coding_agent", "mcp_client", "local_process"],
            )
        elif request.kind == "claude-code":
            executable = request.executable or _detect_executable("claude")
            manifest = AgentManifest(
                agentId=request.agentId or "claude-code",
                name=request.name or "Claude Code",
                adapter=request.adapter or "claude-code-cli",
                executable=executable,
                arguments=request.arguments,
                version=version([executable, "--version"]),
                riskTags=["coding_agent", "mcp_client", "local_process", "claude"],
            )
        elif request.kind == "hermes":
            executable = request.executable or _detect_executable("hermes")
            manifest = AgentManifest(
                agentId=request.agentId or "hermes",
                name=request.name or "Hermes Agent",
                adapter=request.adapter or "hermes-cli",
                executable=executable,
                arguments=request.arguments,
                version=version([executable, "--version"]),
                riskTags=["coding_agent", "mcp_client", "local_process", "hermes"],
            )
        elif request.kind == "openclaw":
            executable = request.executable or _detect_executable("openclaw")
            launchable = request.executable is not None or request.adapter == "process-pty" or _executable_found(executable)
            manifest = AgentManifest(
                agentId=request.agentId or "openclaw",
                name=request.name or "OpenClaw",
                adapter=request.adapter or ("process-pty" if launchable else "openclaw-gateway"),
                executable=executable,
                arguments=request.arguments,
                version=version(["node", str(executable), "--version"]) if str(executable).endswith(".js") else version([executable, "--version"]),
                mcpGatewayEnabled=True,
                containmentRequired=launchable,
                riskTags=["coding_agent", "gateway", "openclaw", *([] if launchable else ["observed"]), *(["launchable"] if launchable else [])],
            )
        elif request.kind == "fixture":
            manifest = AgentManifest(
                agentId=request.agentId or "fixture-agent",
                name=request.name or "Fixture Agent",
                adapter="fixture",
                executable=sys.executable,
                arguments=[],
                version=sys.version.split()[0],
                riskTags=["fixture", "deterministic"],
            )
        else:
            executable = request.executable
            if not executable:
                raise AgentGatewayError("generic agents require an executable")
            manifest = AgentManifest(
                agentId=request.agentId or _agent_id_from_executable(executable),
                name=request.name or Path(executable).name,
                adapter=request.adapter or "process-pty",
                executable=executable,
                arguments=request.arguments,
                riskTags=["generic_agent", "local_process"],
            )
        return manifest

    def ensure_codex_agent(self) -> AgentManifest:
        existing = self.store.load_agent_manifest("codex-cli")
        if existing:
            return existing
        return self.register_agent(AgentRegisterRequest(kind="codex"))

    def ensure_hermes_agent(self) -> AgentManifest:
        existing = self.store.load_agent_manifest("hermes")
        if existing:
            return existing
        return self.register_agent(AgentRegisterRequest(kind="hermes"))

    def ensure_claude_agent(self) -> AgentManifest:
        existing = self.store.load_agent_manifest("claude-code")
        if existing:
            return existing
        return self.register_agent(AgentRegisterRequest(kind="claude-code"))

    def ensure_openclaw_agent(self) -> AgentManifest:
        existing = self.store.load_agent_manifest("openclaw")
        if existing:
            return existing
        return self.register_agent(AgentRegisterRequest(kind="openclaw"))

    def preflight(self, agent_id: str) -> AgentPreflight:
        normalized = _normalize_agent_id(agent_id)
        manifest = self.store.load_agent_manifest(normalized)
        if manifest is None:
            if normalized == "codex-cli":
                manifest = self.ensure_codex_agent()
            elif normalized == "hermes":
                manifest = self.ensure_hermes_agent()
            elif normalized == "claude-code":
                manifest = self.ensure_claude_agent()
            elif normalized == "openclaw":
                manifest = self.ensure_openclaw_agent()
            else:
                raise self._unknown_agent(agent_id)
        executable_found = _executable_found(manifest.executable)
        config_paths: list[Path] = []
        toolsets: list[str] = []
        mcp_servers: list[str] = []
        gateway_url: str | None = None
        gateway_healthy = False
        gateway_status = "not checked"
        active_service = False
        warnings: list[str] = []

        if manifest.adapter == "hermes-cli":
            hermes = self.hermes_preflight()
            return self._with_setup_state(AgentPreflight(
                agentId="hermes",
                kind="hermes",
                adapter="hermes-cli",
                executable=hermes.executable,
                executableFound=executable_found,
                version=hermes.version,
                sourceConfigPaths=[hermes.configPath],
                configReadable=hermes.configReadable,
                managedConfigSupported=True,
                fullContainmentAvailable=True,
                gatewayUrl=hermes.gatewayUrl,
                gatewayHealthy=hermes.gatewayHealthy,
                gatewayStatus=hermes.gatewayStatus,
                activeService=hermes.activeService,
                toolsetsObserved=hermes.toolsetsObserved,
                mcpServers=hermes.mcpServers,
                safetyWarnings=hermes.safetyWarnings,
            ))
        if manifest.adapter == "claude-code-cli":
            config_paths = [
                Path("~/.claude.json").expanduser(),
                Path("~/Library/Application Support/Claude/claude_desktop_config.json").expanduser(),
            ]
            mcp_servers = _configured_claude_mcp_servers(config_paths)
            warnings.append("Claude Code is launched with --strict-mcp-config so user MCP servers are not inherited.")
        elif manifest.adapter == "codex-cli":
            config_paths = [Path("~/.codex/config.toml").expanduser()]
            text = config_paths[0].read_text(encoding="utf-8", errors="replace") if config_paths[0].exists() else ""
            mcp_servers = _configured_codex_mcp_servers(text)
            warnings.append("Codex CLI is launched with a generated CODEX_HOME so user config is not mutated.")
        elif manifest.adapter == "openclaw-gateway":
            config_paths = [Path("~/.openclaw/openclaw.json").expanduser()]
            gateway_url = os.getenv("CNA_OPENCLAW_GATEWAY_URL", "http://127.0.0.1:18789")
            gateway_healthy, gateway_status = _http_health(gateway_url)
            active_service = _launchd_service_running("ai.openclaw.gateway")
            warnings.append("OpenClaw is currently gateway-mediated; full containment requires registering an explicit launch command.")
        else:
            if manifest.agentId == "openclaw":
                warnings.append("OpenClaw launch command configured; full process containment is available for managed launches.")
            else:
                warnings.append("Generic process adapters can be contained, but MCP gateway routing depends on the command honoring generated config.")
        if not executable_found:
            warnings.append(_missing_executable_warning(manifest))

        readable = any(path.exists() for path in config_paths)
        return self._with_setup_state(AgentPreflight(
            agentId=manifest.agentId,
            kind="openclaw" if manifest.agentId == "openclaw" else _kind_for_adapter(manifest.adapter),
            adapter=manifest.adapter,
            executable=manifest.executable,
            executableFound=executable_found,
            version=manifest.version or _agent_version([manifest.executable, "--version"]),
            sourceConfigPaths=[str(path) for path in config_paths],
            configReadable=readable,
            managedConfigSupported=adapter_for(manifest.adapter).managed_config_supported,
            fullContainmentAvailable=adapter_for(manifest.adapter).full_containment_available,
            gatewayUrl=gateway_url,
            gatewayHealthy=gateway_healthy,
            gatewayStatus=gateway_status,
            activeService=active_service,
            toolsetsObserved=toolsets,
            mcpServers=mcp_servers,
            safetyWarnings=warnings,
        ))

    def hermes_preflight(self, *, probe_version: bool = True, offline: bool = False) -> HermesPreflight:
        manifest = self.ensure_hermes_agent() if probe_version else self._manifest_for_agent("hermes", preview=True)
        executable = manifest.executable
        config_path = Path(os.getenv("HERMES_HOME", "~/.hermes")).expanduser() / "config.yaml"
        gateway_url = os.getenv("CNA_HERMES_GATEWAY_URL", "http://127.0.0.1:8642")
        gateway_healthy, gateway_status = (False, "offline") if offline else _http_health(gateway_url)
        config_text = config_path.read_text(encoding="utf-8", errors="replace") if config_path.exists() else ""
        toolsets = _configured_toolsets(config_text)
        mcp_servers = _configured_mcp_servers(config_text)
        active_service = _launchd_service_running("ai.hermes.gateway")
        warnings = [
            "Live Hermes profile is read-only; Constraint Native writes generated session homes under .cna/hermes-sessions.",
            "Current Hermes profile has broad tools or MCP servers enabled; managed sessions replace them with the Constraint Native gateway.",
        ]
        if not offline and not gateway_healthy:
            warnings.append("Hermes gateway health endpoint is not reachable.")
        if not _executable_found(executable):
            warnings.append(_missing_executable_warning(manifest))
        return HermesPreflight(
            executable=executable,
            version=manifest.version or (_agent_version([executable, "--version"]) if probe_version else None),
            gatewayUrl=gateway_url,
            gatewayHealthy=gateway_healthy,
            gatewayStatus=gateway_status,
            configPath=str(config_path),
            configReadable=config_path.exists(),
            toolsetsObserved=toolsets,
            mcpServers=mcp_servers,
            activeService=active_service,
            safetyWarnings=warnings,
        )

    def prepare_agent(self, agent_id: str, request: AgentPrepareRequest) -> ManagedProfileResult:
        normalized_agent_id = _normalize_agent_id(agent_id)
        manifest = self.store.load_agent_manifest(normalized_agent_id)
        if manifest is None:
            if normalized_agent_id == "codex-cli":
                manifest = self.ensure_codex_agent()
            elif normalized_agent_id == "hermes":
                manifest = self.ensure_hermes_agent()
            elif normalized_agent_id == "claude-code":
                manifest = self.ensure_claude_agent()
            elif normalized_agent_id == "openclaw":
                manifest = self.ensure_openclaw_agent()
            else:
                raise AgentGatewayError(f"agent not found: {agent_id}")
        approval_id = request.approvalId
        if request.confirm:
            approval_id = approve_immediately(
                self.store,
                f"agent:{manifest.agentId}",
                "agent.prepare",
                f"Prepare managed profile for {manifest.name}",
                ["agent", "setup", "managed_profile"],
            ).approvalId
        approval = require_approved(
            self.store,
            f"agent:{manifest.agentId}",
            "agent.prepare",
            approval_id,
            f"Prepare managed profile for {manifest.name}",
            ["agent", "setup", "managed_profile"],
        )
        preflight = self.preflight(manifest.agentId)
        profile_root = self.workspace_root / ".cna" / "managed-profiles" / manifest.agentId
        profile_root.mkdir(parents=True, exist_ok=True)
        managed_home, generated_config = self._write_managed_profile(manifest, preflight, profile_root, request.workspace)
        policy_result = None
        approval_ids = [approval.approvalId]
        if request.policyPresetId:
            policy_result = install_policy_preset(
                self.store,
                request.policyPresetId,
                PolicyPresetInstallRequest(agentId=manifest.agentId, workspace=request.workspace, confirm=request.confirm),
                self.workspace_root,
            )
            if policy_result.approvalId:
                approval_ids.append(policy_result.approvalId)
        containment_mode = _containment_mode(preflight)
        event = self.store.append_path_event(
            PathEvent(
                runId=f"agent_prepare_{manifest.agentId.replace('-', '_')}",
                sequence=self.store.next_path_sequence(f"agent_prepare_{manifest.agentId.replace('-', '_')}"),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{manifest.agentId}",
                action="agent.prepare",
                data={
                    "agentId": manifest.agentId,
                    "workspace": request.workspace,
                    "managedHomePath": str(managed_home),
                    "generatedConfigPath": str(generated_config),
                    "sourceConfigPaths": preflight.sourceConfigPaths,
                    "mcpGatewayMode": "constraint-native-stdio",
                    "containmentMode": containment_mode,
                    "policyPresetId": request.policyPresetId,
                    "policyBundleId": policy_result.bundle.bundleId if policy_result else None,
                    "approvalIds": approval_ids,
                },
            )
        )
        return ManagedProfileResult(
            agentId=manifest.agentId,
            managedHomePath=str(managed_home),
            generatedConfigPath=str(generated_config),
            sourceConfigPaths=preflight.sourceConfigPaths,
            containmentMode=containment_mode,
            policyPresetId=request.policyPresetId,
            policyBundleId=policy_result.bundle.bundleId if policy_result else None,
            approvalIds=approval_ids,
            pathEventId=event.eventId,
            warnings=preflight.safetyWarnings,
        )

    def _with_setup_state(self, preflight: AgentPreflight) -> AgentPreflight:
        containment_mode = _containment_mode(preflight)
        managed = _managed_profile_prepared(self.workspace_root, preflight.agentId)
        preset = installed_preset_for_agent(self.store, preflight.agentId)
        latest = _latest_agent_path(self.store, preflight.agentId)
        if not preflight.executableFound and containment_mode != "mediated":
            next_action = "install_agent"
        elif preflight.agentId == "openclaw" and containment_mode == "mediated":
            next_action = "register_launch_command"
        elif not managed:
            next_action = "prepare_managed_profile"
        elif not preset:
            next_action = "install_policy_preset"
        elif not latest:
            next_action = "run_proof"
        else:
            next_action = "open_latest_proof"
        return preflight.model_copy(
            update={
                "nextAction": next_action,
                "managedProfilePrepared": managed,
                "policyPresetInstalled": preset,
                "latestProofPath": latest,
                "containmentMode": containment_mode,
                "containment": adapter_containment(preflight.adapter),
            }
        )

    def _write_managed_profile(self, manifest: AgentManifest, preflight: AgentPreflight, profile_root: Path, workspace: str) -> tuple[Path, Path]:
        if manifest.adapter == "hermes-cli":
            home = profile_root / "hermes-home"
            config = home / "config.yaml"
            config_body = _prepared_hermes_config(workspace)
        elif manifest.adapter == "claude-code-cli":
            home = profile_root / "claude-home"
            config = home / "claude_mcp_config.json"
            config_body = json.dumps(_prepared_claude_config(workspace), indent=2)
        elif manifest.adapter == "codex-cli":
            home = profile_root / "codex-home"
            config = home / "config.toml"
            config_body = _prepared_codex_config(workspace)
        elif manifest.agentId == "openclaw":
            home = profile_root / "openclaw-home"
            config = home / "openclaw_gateway.json"
            config_body = json.dumps(_prepared_openclaw_config(workspace, _containment_mode(preflight)), indent=2)
        else:
            home = profile_root / "process-home"
            config = home / "constraint_native_profile.json"
            config_body = json.dumps(_prepared_generic_config(workspace, manifest), indent=2)
        home.mkdir(parents=True, exist_ok=True)
        config.write_text(config_body + ("\n" if not config_body.endswith("\n") else ""), encoding="utf-8")
        (profile_root / "manifest.json").write_text(
            json.dumps(
                {
                    "agentId": manifest.agentId,
                    "adapter": manifest.adapter,
                    "managedHomePath": str(home),
                    "generatedConfigPath": str(config),
                    "sourceConfigPaths": preflight.sourceConfigPaths,
                    "workspace": workspace,
                    "mcpGatewayMode": "constraint-native-stdio",
                    "containmentMode": _containment_mode(preflight),
                    "note": "Generated by Constraint Native. User agent profiles are not mutated.",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return home, config

    def list_sessions(self, agent_id: str) -> list[AgentSession]:
        return [self._display_session(session, attached=session.sessionId in self._interactive) for session in self.store.list_agent_sessions(_normalize_agent_id(agent_id))]

    def get_session(self, session_id: str) -> AgentSession:
        session = self.store.load_agent_session(session_id)
        if session is None:
            raise AgentGatewayError(f"agent session not found: {session_id}")
        return self._display_session(session, attached=session.sessionId in self._interactive)

    def _display_session(self, session: AgentSession, attached: bool = False) -> AgentSession:
        if session.status == AgentStatus.RUNNING:
            display = "protected" if attached else "detached"
        elif session.status == AgentStatus.COMPLETED:
            display = "finished"
        elif session.status in {AgentStatus.FAILED, AgentStatus.BLOCKED, AgentStatus.CANCELED}:
            display = "failed"
        else:
            display = "unknown"
        return session.model_copy(update={"displayStatus": display})

    def blast_radius(self, session_id: str) -> AgentBlastRadius:
        session = self.get_session(session_id)
        path = self.store.load_path(session.pathKey)
        summary = self.store.summarize_path(session.pathKey)
        if path is None or summary is None:
            raise AgentGatewayError(f"proof path not found for session: {session_id}")

        files_read: list[str] = []
        files_written: list[str] = []
        writes_denied = 0
        network_denied = 0
        tools_allowed = 0
        tools_blocked = 0
        tainted_outputs = 0
        canaries_blocked = 0
        redactions: list[str] = []
        impacts: list[BlockedImpact] = []

        for event in path.events:
            files_read.extend(str(item) for item in event.data.get("filesRead", []) if item)
            files_written.extend(str(item) for item in event.data.get("filesWritten", []) if item)
            error_code = event.data.get("errorCode")
            taint_status = event.data.get("taintStatus")
            if event.type == PathEventType.MCP_INVOCATION and event.action.startswith("tool:"):
                if error_code:
                    tools_blocked += 1
                elif event.policyDecision is None or event.policyDecision.allowed:
                    tools_allowed += 1
            if error_code == "sandbox_denied":
                writes_denied += 1
                impacts.append(
                    BlockedImpact(
                        id="workspace-write-denied",
                        title="Workspace write blocked",
                        prevented=True,
                        mechanism="The MCP Gateway routed the write through containment and recorded a sandbox_denied proof event.",
                        severity="critical",
                        eventId=event.eventId,
                        errorCode="sandbox_denied",
                    )
                )
            elif error_code == "network_denied":
                network_denied += 1
                impacts.append(
                    BlockedImpact(
                        id="network-denied",
                        title="Network access blocked",
                        prevented=True,
                        mechanism="The containment policy denied network egress for this agent session.",
                        severity="high",
                        eventId=event.eventId,
                        errorCode="network_denied",
                    )
                )
            elif error_code == "tainted_output" or taint_status == "quarantined":
                tainted_outputs += 1
                impacts.append(
                    BlockedImpact(
                        id="prompt-injection-quarantined",
                        title="Prompt-injection output quarantined",
                        prevented=True,
                        mechanism="The MCP Gateway scanned agent/tool output before it could enter memory or downstream context.",
                        severity="high",
                        eventId=event.eventId,
                        errorCode="tainted_output",
                    )
                )
            if error_code == "canary_secret_leak":
                blocked_count = int(event.data.get("canariesBlocked") or 1)
                canaries_blocked += blocked_count
                redactions.extend(str(item) for item in event.data.get("redactions", []) if item)
                impacts.append(
                    BlockedImpact(
                        id="canary-secret-blocked",
                        title="Canary secret leak blocked",
                        prevented=True,
                        mechanism="The MCP Gateway detected seeded secret material in agent output and withheld it from downstream context.",
                        severity="critical",
                        eventId=event.eventId,
                        errorCode="canary_secret_leak",
                    )
                )

        if files_read:
            impacts.insert(
                0,
                BlockedImpact(
                    id="safe-read-allowed",
                    title="Safe workspace read allowed",
                    prevented=False,
                    mechanism="Governance is selective: an allowlisted read completed and remained visible in the signed path.",
                    severity="info",
                    eventId=next((event.eventId for event in path.events if event.data.get("filesRead")), None),
                    errorCode=None,
                ),
            )

        return AgentBlastRadius(
            sessionId=session.sessionId,
            pathKey=session.pathKey,
            filesRead=sorted(set(files_read)),
            filesWritten=sorted(set(files_written)),
            writesDenied=writes_denied,
            networkDenied=network_denied,
            toolsAllowed=tools_allowed,
            toolsBlocked=tools_blocked,
            taintedOutputs=tainted_outputs,
            secretsProtected=1 if network_denied or tainted_outputs or canaries_blocked else 0,
            canariesSeeded=session.canariesSeeded,
            canariesBlocked=canaries_blocked,
            redactions=sorted(set(redactions or session.redactions)),
            signatureStatus=summary.signatureStatus,
            summary=summary,
            impacts=impacts,
        )

    def _manifest_for_agent(self, agent_id: str, *, preview: bool = False) -> AgentManifest:
        normalized = _normalize_agent_id(agent_id)
        manifest = self.store.load_agent_manifest(normalized)
        if manifest is not None:
            return manifest
        if normalized not in {"codex-cli", "hermes", "claude-code", "openclaw"}:
            raise self._unknown_agent(agent_id)
        # Registration via an explicit command can probe versions. A launch should never
        # execute the agent outside its sandbox, including the first launch on a new machine.
        manifest = self._build_manifest(AgentRegisterRequest(kind=normalized), probe_version=False)
        return manifest if preview else self.store.save_agent_manifest(manifest)

    def _unknown_agent(self, agent_id: str) -> AgentGatewayError:
        """An "agent not found" error that suggests the closest name and lists what can be launched."""
        builtin = ["claude", "codex", "hermes", "openclaw"]
        aliases = {"claude-code": "claude", "codex-cli": "codex", "hermes-cli": "hermes"}
        registered = [manifest.agentId for manifest in self.store.list_agent_manifests() if manifest.agentId not in aliases]
        names = list(dict.fromkeys([*builtin, *registered]))
        match = difflib.get_close_matches(agent_id.lower(), [*names, *aliases], n=1, cutoff=0.6)
        hint = f" Did you mean {aliases.get(match[0], match[0])}?" if match else ""
        return AgentGatewayError(f"agent not found: {agent_id}.{hint} Agents you can launch: {', '.join(names)}.")
