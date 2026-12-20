"""Session setup shared by headless and interactive launches: capsule, broker, egress proxy, OS sandbox, signing-key isolation and launch events."""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from ..governance import sign_capability, sign_policy_decision
from ..path_safety import DEFAULT_IGNORED_DIRS, plan_copy, safe_copy_tree
from ..schemas import (
    AgentManifest,
    AgentRunProfile,
    AgentSession,
    CapabilityGrant,
    PathEvent,
    PathEventType,
    PolicyDecision,
)
from .. import agent_sandbox
from ..containment import adapter_containment
from ..egress import EgressProxy
from ..session_broker import SessionBroker
from ..signing import sha256_text
from ..state_paths import default_state_dir, is_within
from ..trust import TrustStore
from .environment import ENV_KEY_VARIABLES, _canary_values, _seed_canaries
from .adapters import ADAPTERS, adapter_for
from .errors import AgentGatewayError
from .modes import _broker_source, _session_mode




# Folders left out of an agent's capsule copy (build output, dependencies, VCS and runtime state).
CAPSULE_IGNORED_DIRS = DEFAULT_IGNORED_DIRS | {".DS_Store"}


@dataclass
class _AgentSessionSetup:
    session: AgentSession
    workspace: Path
    capsule_workspace: Path
    path_key: str
    grant: CapabilityGrant
    managed_home: Path | None
    managed_config: Path | None
    canaries: dict[str, str]
    broker: "SessionBroker | None" = None
    egress: "EgressProxy | None" = None
    offline: bool = False
    include_env_files: bool = False
    excluded_env_files: int = 0

    @property
    def private_tmp(self) -> Path:
        return self.capsule_workspace.parent / "tmp"



class SessionSetupMixin:
    """Session setup shared by headless and interactive launches: capsule, broker, egress proxy, OS sandbox, signing-key isolation and launch events."""

    broker_type = SessionBroker
    restricted_reads = False
    proxy_type = EgressProxy

    def _prepare_agent_session(
        self,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        launched_from: str,
        grant_max_calls: int,
        interactive: bool,
        allowed_hosts: tuple[str, ...] = (),
        offline: bool = False,
        include_env_files: bool = False,
    ) -> _AgentSessionSetup:
        # The copy itself refuses unsafe links before writing anything, so no extra scan here.
        workspace = self._checked_workspace(profile.workspace, scan=False)
        self._assert_signing_key_isolated(workspace)

        preflight = self.hermes_preflight(probe_version=False, offline=offline) if manifest.adapter == "hermes-cli" else None
        canaries = _canary_values() if profile.canaryDrill or manifest.adapter == "hermes-cli" else {}
        mcp_adapters = {name for name, adapter in ADAPTERS.items() if adapter.uses_managed_mcp_gateway}
        if not interactive:
            mcp_adapters.add("fixture")
        session = AgentSession(
            agentId=manifest.agentId,
            task=profile.task,
            workspace=str(workspace),
            capsulePath="pending",
            pathKey="pending",
            containmentPolicy=profile.policy,
            sessionMode=_session_mode(manifest, profile),
            gatewayUrl=preflight.gatewayUrl if preflight else None,
            sourceConfigPath=preflight.configPath if preflight else None,
            mcpGatewayMode="managed-stdio" if manifest.adapter in mcp_adapters else None,
            canariesSeeded=list(canaries.keys()),
            toolsetsObserved=preflight.toolsetsObserved if preflight else [],
            liveGatewayHealthy=preflight.gatewayHealthy if preflight else False,
            launchedFrom=launched_from,
            displayStatus="protected",
            containment=adapter_for(manifest.adapter).containment(interactive=interactive),
        )
        path_key = f"agent_{session.sessionId}"
        capsule_workspace = self._session_dir(session.sessionId) / "workspace"
        excluded_env_files = self._prepare_capsule(workspace, capsule_workspace, exclude_env_files=interactive and not include_env_files)
        if canaries:
            _seed_canaries(capsule_workspace, canaries)

        grant = sign_capability(
            CapabilityGrant(
                subject=f"agent:{manifest.agentId}",
                capability="mcp.tool.call",
                scopes=["mcp.tool.call"],
                pathPolicies=["."],
                budget={"maxCalls": grant_max_calls, "remainingCalls": grant_max_calls},
            )
        )
        self.store.save_capability_grant(grant)

        broker = self.broker_type(
            store=self.store,
            session_id=session.sessionId,
            path_key=path_key,
            grant_id=grant.grantId,
            workspace=capsule_workspace,
            source=_broker_source(manifest, profile, interactive),
            canaries=canaries,
            offline=offline,
        ).start()
        self._brokers[session.sessionId] = broker
        egress: EgressProxy | None = None
        if interactive and allowed_hosts:
            try:
                egress = self.proxy_type(self.store, path_key, list(allowed_hosts), subject=f"agent:{manifest.agentId}", canaries=canaries).start()
            except OSError as exc:
                self._stop_broker(session.sessionId)
                raise AgentGatewayError("Could not start the network proxy. Launch cancelled.") from exc
            self._egress[session.sessionId] = egress
            note = "Configured proxy hosts: " + ", ".join(allowed_hosts) + "."
            current = session.containment or adapter_containment(manifest.adapter)
            advisory = current.model_copy(update={"network": "proxy-allowlist-advisory", "basis": [*current.basis, note]})
            session = session.model_copy(update={"containment": advisory})

        managed_home = None
        managed_config = None
        try:
            if manifest.adapter == "hermes-cli":
                managed_home, managed_config = self._prepare_hermes_home(session.sessionId, broker, manifest, preflight, copy_auth=profile.useLiveModel)
            elif manifest.adapter == "claude-code-cli":
                managed_home, managed_config = self._prepare_claude_home(session.sessionId, broker)
            elif manifest.adapter == "codex-cli":
                managed_home, managed_config = self._prepare_codex_home(session.sessionId, broker)
        except Exception:
            self._stop_broker(session.sessionId)
            raise

        session = session.model_copy(
            update={
                "pathKey": path_key,
                "capsulePath": str(capsule_workspace),
                "managedHomePath": str(managed_home) if managed_home else None,
                "generatedConfigPath": str(managed_config) if managed_config else None,
            }
        )
        self.store.save_agent_session(session)
        if interactive:
            self._append_interactive_launch_events(
                session, manifest, workspace, capsule_workspace, grant, allowed_hosts,
                offline=offline, include_env_files=include_env_files, excluded_env_files=excluded_env_files,
            )
        else:
            self._append_agent_launch_events(session, manifest, profile, workspace, capsule_workspace, grant)

        return _AgentSessionSetup(
            session=session,
            workspace=workspace,
            capsule_workspace=capsule_workspace,
            path_key=path_key,
            grant=grant,
            managed_home=managed_home,
            managed_config=managed_config,
            canaries=canaries,
            broker=broker,
            egress=egress,
            offline=offline,
            include_env_files=include_env_files,
            excluded_env_files=excluded_env_files,
        )

    def _apply_agent_sandbox(
        self, setup: "_AgentSessionSetup", manifest: AgentManifest, command: list[str],
        allow_unsandboxed: bool, *, require_network_enforcement: bool = False,
    ) -> tuple[list[str], AgentSession]:
        """Wrap an interactive agent in the macOS sandbox, or refuse (fail closed).

        Non-macOS stays policy-only (a Linux sandbox is planned). On macOS a missing sandbox-exec, a profile that
        can't express a needed rule, or a profile sandbox-exec rejects all refuse the launch, unless the user
        explicitly passed allowUnsandboxed, which is then recorded in the session's containment.
        """
        session = setup.session
        if not agent_sandbox.macos_sandbox_expected():
            return command, session

        def unsandboxed(reason: str) -> tuple[list[str], AgentSession]:
            if require_network_enforcement:
                raise AgentGatewayError(f"Cannot enforce the requested network restrictions. Launch refused: {reason}.")
            if not allow_unsandboxed:
                raise AgentGatewayError(f"refusing to launch without the macOS sandbox: {reason}. Pass allowUnsandboxed to run policy-only anyway.")
            containment = session.containment or adapter_containment(manifest.adapter)
            note = f"User chose to run without the OS sandbox (allowUnsandboxed): {reason}."
            updated = session.model_copy(update={"containment": containment.model_copy(update={"osSandbox": "none", "basis": [*containment.basis, note]})})
            self.store.save_agent_session(updated)
            return command, updated

        sandbox_exec = agent_sandbox.sandbox_exec_path()
        if sandbox_exec is None:
            return unsandboxed("sandbox-exec not found")
        home = Path(os.environ.get("HOME") or Path.home())
        runtime_src = (self.workspace_root / "services" / "runtime").resolve()
        spec = agent_sandbox.AgentSandboxSpec(
            capsule=setup.capsule_workspace,
            managed_home=setup.managed_home,
            home=home,
            state_dir=default_state_dir(),
            repo_root=self.workspace_root,
            source_workspace=setup.workspace,
            private_tmp=setup.private_tmp,
            offline=setup.offline,
            restricted_reads=self.restricted_reads,
            # The MCP relay runs inside the sandbox: it needs the runtime source and Python, nothing else of the repo.
            read_prefixes=[runtime_src, Path(sys.prefix), Path(sys.base_prefix), *agent_sandbox.agent_install_prefixes(command[0], home),
                           *([Path(command[0]).resolve()] if self.restricted_reads else [])],
            broker_socket=setup.broker.socket_path if setup.broker else None,
            egress_port=setup.egress.port if setup.egress else None,
        )
        try:
            profile_text = agent_sandbox.build_agent_profile(spec)
        except agent_sandbox.SandboxUnavailable as exc:
            return unsandboxed(f"profile rules unavailable ({exc})")
        profile_path = self._session_dir(session.sessionId) / "agent.sb"
        profile_path.parent.mkdir(parents=True, exist_ok=True)
        profile_path.write_text(profile_text, encoding="utf-8")
        ok, detail = agent_sandbox.check_profile(sandbox_exec, profile_path)
        if not ok:
            return unsandboxed(f"sandbox-exec rejected the generated profile ({detail or 'no detail'})")
        digest = hashlib.sha256(profile_text.encode("utf-8")).hexdigest()
        network = "offline" if setup.offline else "proxy-allowlist" if setup.egress is not None else None
        self.store.append_path_event(
            PathEvent(
                runId=setup.path_key,
                sequence=self.store.next_path_sequence(setup.path_key),
                type=PathEventType.POLICY_DECISION,
                subject=f"agent:{manifest.agentId}",
                action="interactive:sandbox:profile",
                data={
                    "profileSha256": digest,
                    "profileVersion": agent_sandbox.PROFILE_VERSION,
                    "profilePath": str(profile_path),
                    "networkDenied": network is not None,
                    "networkMode": network or "open",
                    "privateTemp": True,
                    "allowedHosts": setup.egress.allowed_hosts if setup.egress else [],
                },
            )
        )
        containment = session.containment or adapter_containment(manifest.adapter)
        basis = [note for note in containment.basis if not note.startswith("No OS sandbox wraps")]
        basis.append(f"macOS sandbox ({agent_sandbox.PROFILE_VERSION}, sha256 {digest[:16]}…): reads of $HOME and the repo denied except the capsule, managed home and the agent's install dirs; writes limited to session directories and /dev. Shared macOS temp files are restricted.")
        if setup.offline:
            basis.append("Offline. Only the local MCP broker socket is allowed. Upstream MCP servers are disabled.")
        elif network:
            basis.append("Direct network denied by the sandbox; only the MCP broker socket and the egress proxy are reachable, so the proxy allowlist is enforced.")
        update: dict[str, object] = {
            "osSandbox": "macos-sandbox",
            "fsRead": "gateway-only" if containment.fsRead == "gateway-only" else "capsule-and-system",
            "fsWrite": "none" if containment.fsWrite == "none" else "capsule-only",
            "basis": basis,
        }
        if network:
            update["network"] = network
        updated = session.model_copy(update={"containment": containment.model_copy(update=update)})
        self.store.save_agent_session(updated)
        return [sandbox_exec, "-f", str(profile_path), *command], updated

    def _session_dir(self, session_id: str) -> Path:
        """Per-session folder in the private state dir, keyed by repo (design decision 4).

        Keeping the capsule outside the repo means the agent's working directory isn't a few `..` away from the
        real repository, and the macOS sandbox profile can deny the whole repo while allowing this folder.
        """
        repo_key = sha256_text(str(self.workspace_root))[:12]
        return default_state_dir() / "sessions" / repo_key / session_id

    def _stop_broker(self, session_id: str) -> None:
        """Stop a session's runtime-side services: the MCP broker and any egress proxy."""
        broker = self._brokers.pop(session_id, None)
        if broker is not None:
            broker.stop()
        egress = self._egress.pop(session_id, None)
        if egress is not None:
            egress.stop()

    def _relay_env(self, broker: SessionBroker) -> dict[str, str]:
        """MCP server env for the agent's config: the relay needs only these (no DB, trust or canaries)."""
        return {"PYTHONPATH": str((self.workspace_root / "services" / "runtime").resolve())} | broker.relay_env()

    def _checked_workspace(self, value: str, scan: bool = True) -> Path:
        """Resolve the workspace and refuse one that can't be used: missing, the home folder, or (``scan``) not copyable."""
        workspace = self._workspace(value)
        if not workspace.exists() or not workspace.is_dir():
            raise AgentGatewayError(f"workspace not found: {workspace}")
        self._assert_safe_workspace(workspace)
        if scan:
            self._workspace_plan(workspace)
        return workspace

    @staticmethod
    def _workspace_plan(workspace: Path, *, exclude_env_files: bool = False, excluded_env: list[Path] | None = None):
        try:
            return plan_copy(workspace, ignored_dirs=CAPSULE_IGNORED_DIRS, exclude_env_files=exclude_env_files, excluded_env=excluded_env)
        except (OSError, ValueError) as exc:
            raise AgentGatewayError(str(exc)) from exc

    def _assert_safe_workspace(self, workspace: Path) -> None:
        """Refuse a workspace that would copy the user's private files into the capsule.

        The capsule is a full copy of the workspace, and the agent may read all of it (even under the macOS
        sandbox), so the home folder, any folder containing it (such as ``/``), or a folder containing the
        runtime's own state can never be a workspace. ``constraint-native launch`` defaults to the current folder,
        so running it from ``~`` used to copy ~/.ssh and the rest of the home folder (found 2026-11-27).
        """
        home = Path(os.environ.get("HOME") or Path.home()).resolve()
        if workspace == home or is_within(home, workspace):
            raise AgentGatewayError(
                f"refusing to use {workspace} as the agent workspace: it is (or contains) your home folder, and the agent "
                "would get a copy of everything in it. cd into a project folder, or pass --workspace PATH."
            )
        state = default_state_dir().resolve()
        if is_within(state, workspace):
            raise AgentGatewayError(
                f"refusing to use {workspace} as the agent workspace: it contains the runtime's state folder ({state}), "
                "which holds keys and other sessions. Pick a project folder outside it."
            )

    def _assert_signing_key_isolated(self, workspace: Path) -> None:
        """Refuse to launch an agent that could reach the governance signing key.

        Refused when the key is supplied by environment variable (it would have to be handed to the gateway
        subprocess, whose config the agent can read), or when the file-backed key lives inside the workspace
        being copied or inside the runtime's ``.cna`` state dir that holds capsules and managed homes.
        """
        supplied = [name for name in ENV_KEY_VARIABLES if os.getenv(name)]
        if supplied:
            raise AgentGatewayError(
                f"refusing to launch an agent while the signing key is supplied by environment ({', '.join(supplied)}); "
                "use the file or keychain trust backend so the key never enters agent-reachable config"
            )
        store = TrustStore()
        if store.backend != "file":
            return
        reachable_roots = [workspace, self.workspace_root / ".cna"]
        for key_path in (store._file_path(), store._ed25519_file_path()):
            for root in reachable_roots:
                if is_within(key_path, root):
                    raise AgentGatewayError(
                        f"refusing to launch an agent: the signing key file {key_path} is inside {root}, which the agent can reach. "
                        "Unset CNA_TRUST_PATH to use the private per-user state dir, or point it outside the repository."
                    )

    def _append_agent_launch_events(
        self,
        session: AgentSession,
        manifest: AgentManifest,
        profile: AgentRunProfile,
        workspace: Path,
        capsule_workspace: Path,
        grant: CapabilityGrant,
    ) -> None:
        launch_decision = sign_policy_decision(
            PolicyDecision(
                subject=f"agent:{manifest.agentId}",
                action="agent.run",
                targetPath=str(workspace),
                allowed=True,
                reason="approval and containment policy allow launching this agent session",
                riskTags=["agent", "containment"],
            )
        )
        self.store.append_path_event(
            PathEvent(
                runId=session.pathKey,
                sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{manifest.agentId}",
                action="launch",
                policyDecision=launch_decision,
                data={
                    "adapter": manifest.adapter,
                    "executable": manifest.executable,
                    "task": profile.task,
                    "workspace": str(workspace),
                    "capsulePath": str(capsule_workspace),
                    "fullContainment": profile.policy.level == "full",
                    "mcpGatewayEnabled": manifest.mcpGatewayEnabled,
                    "gatewayUrl": session.gatewayUrl,
                    "managedHomePath": session.managedHomePath,
                    "generatedConfigPath": session.generatedConfigPath,
                    "sourceConfigPath": session.sourceConfigPath,
                    "mcpGatewayMode": session.mcpGatewayMode,
                    "canariesSeeded": session.canariesSeeded,
                    "liveGatewayHealthy": session.liveGatewayHealthy,
                    "sessionMode": session.sessionMode,
                },
            )
        )
        self.store.append_path_event(
            PathEvent(
                runId=session.pathKey,
                sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.CAPABILITY_GRANT,
                subject=f"agent:{manifest.agentId}",
                action="grant:mcp.tool.call",
                capabilityGrant=grant,
                data={"scopes": grant.scopes, "pathPolicies": grant.pathPolicies, "gateway": "constraint.native"},
            )
        )

    def _append_interactive_launch_events(
        self,
        session: AgentSession,
        manifest: AgentManifest,
        workspace: Path,
        capsule_workspace: Path,
        grant: CapabilityGrant,
        allowed_hosts: tuple[str, ...],
        *,
        offline: bool,
        include_env_files: bool,
        excluded_env_files: int,
    ) -> None:
        launch_decision = sign_policy_decision(
            PolicyDecision(
                subject=f"agent:{manifest.agentId}",
                action="agent.session.start",
                targetPath=str(workspace),
                allowed=True,
                reason="auto-audited local approval allows launching this protected interactive session",
                riskTags=["agent", "containment", "interactive"],
            )
        )
        self.store.append_path_event(
            PathEvent(
                runId=session.pathKey,
                sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.AGENT_SESSION,
                subject=f"agent:{manifest.agentId}",
                action="interactive:launch",
                policyDecision=launch_decision,
                data={
                    "adapter": manifest.adapter,
                    "requestedProxyHosts": list(allowed_hosts),
                    "offline": offline,
                    "includeEnvFiles": include_env_files,
                    "excludedEnvFiles": excluded_env_files,
                    "executable": manifest.executable,
                    "workspace": str(workspace),
                    "capsulePath": str(capsule_workspace),
                    "sessionMode": session.sessionMode,
                    "managedHomePath": session.managedHomePath,
                    "generatedConfigPath": session.generatedConfigPath,
                    "mcpGatewayMode": session.mcpGatewayMode,
                },
            )
        )
        self.store.append_path_event(
            PathEvent(
                runId=session.pathKey,
                sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.CAPABILITY_GRANT,
                subject=f"agent:{manifest.agentId}",
                action="grant:mcp.tool.call",
                capabilityGrant=grant,
                data={"scopes": grant.scopes, "pathPolicies": grant.pathPolicies, "gateway": "constraint.native"},
            )
        )

    def _workspace(self, value: str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = self.workspace_root / path
        return path.resolve()

    def _prepare_capsule(self, workspace: Path, capsule_workspace: Path, *, exclude_env_files: bool = False) -> int:
        excluded_env: list[Path] = []
        if capsule_workspace.exists():
            shutil.rmtree(capsule_workspace)
        try:
            safe_copy_tree(
                workspace, capsule_workspace, ignored_dirs=CAPSULE_IGNORED_DIRS,
                exclude_env_files=exclude_env_files, excluded_env=excluded_env,
            )
        except (OSError, ValueError) as exc:
            raise AgentGatewayError(str(exc)) from exc
        if not (capsule_workspace / "README.md").exists():
            (capsule_workspace / "README.md").write_text("Constraint Native governed agent capsule.\n", encoding="utf-8")
        return len(excluded_env)

