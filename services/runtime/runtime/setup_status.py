from __future__ import annotations

import os
import shutil
from pathlib import Path

from .agents import AgentGateway, AgentGatewayError
from .schemas import AgentAdapter, AgentPreflight, SetupCheck, SetupStatus, TrustStatus
from .sandbox import probe_sandbox_read_containment
from .storage import RunStore
from .strict_runner import strict_runner_available
from .trust import TrustStore


AGENT_IDS = ("hermes", "claude-code", "codex-cli", "openclaw")


def build_setup_status(store: RunStore, workspace_root: str | Path = ".") -> SetupStatus:
    root = Path(workspace_root).resolve()
    trust_material = TrustStore().load_or_create()
    trust = TrustStatus(
        backend=trust_material.backend,
        service=trust_material.service,
        account=trust_material.account,
        initialized=trust_material.initialized,
        fingerprint=trust_material.fingerprint,
        signingAlgorithm="ed25519" if trust_material.public_key else "legacy_hmac",
        publicKey=trust_material.public_key,
        legacyKeyPresent=trust_material.key is not None,
    )
    sandbox_available = shutil.which("sandbox-exec") is not None
    strict_available, strict_runner_path = strict_runner_available(root)
    strict_probe = probe_sandbox_read_containment(root, strict_runner=True) if strict_available else {}
    strict_sandbox_usable = bool(strict_probe.get("strictSandboxUsable"))
    sandbox_read_containment = "compatibility" if sandbox_available and os.getenv("CNA_DISABLE_PLUGIN_SANDBOX") != "1" else "policy-only"
    sandbox_compatibility_grants = ["file-read-data"] if sandbox_read_containment == "compatibility" else []
    live_hermes_enabled = os.getenv("CNA_ENABLE_LIVE_HERMES") == "1"
    # Every request needs a token since Phase 1 item 7: per-launch from the native app, else a private token file.
    local_api_protected = True
    token_source = "per-launch token from the native app" if os.getenv("CNA_LOCAL_API_TOKEN") else "dev token file in the private state dir"
    gateway = AgentGateway(store=store, workspace_root=root)
    preflights = [_preflight_or_placeholder(gateway, agent_id) for agent_id in AGENT_IDS]
    latest_paths = _latest_proof_paths(store)

    checks = [
        SetupCheck(
            id="runtime-sidecar",
            title="Runtime Sidecar",
            status="ready",
            detail=f"FastAPI runtime requires a local API token ({token_source}) and accepts loopback Host headers only.",
            system="runtime",
            action=None,
        ),
        SetupCheck(
            id="trust-root",
            title="Local Trust Root",
            status="ready" if trust.initialized and trust.fingerprint else "warning",
            detail=f"Signing key ready: {trust.fingerprint}" if trust.fingerprint else "Signing key is not initialized yet.",
            system=trust.backend,
            action=None if trust.fingerprint else "Initialize or rotate trust",
        ),
        SetupCheck(
            id="macos-sandbox",
            title="macOS Sandbox",
            status="ready" if sandbox_available else "warning",
            detail=_sandbox_detail(sandbox_available, sandbox_read_containment),
            system="sandbox-exec",
        ),
        SetupCheck(
            id="strict-native-runner",
            title="Strict Native Runner",
            status="ready" if strict_sandbox_usable else ("warning" if strict_available else "blocked"),
            detail=_strict_runner_detail(strict_available, strict_runner_path, strict_sandbox_usable),
            system="ConstraintNativeStrictRunner",
            action=None if strict_sandbox_usable else "Run npm run macos:build and cna sandbox probe --strict-runner",
        ),
        SetupCheck(
            id="live-hermes-gate",
            title="Live Hermes Gate",
            status="ready" if live_hermes_enabled else "warning",
            detail="CNA_ENABLE_LIVE_HERMES is active for this runtime." if live_hermes_enabled else "Live Hermes requires explicit app confirmation and a runtime restart.",
            system="hermes",
            action=None if live_hermes_enabled else "Enable live Hermes",
        ),
    ]
    checks.extend(_agent_checks(preflights))

    return SetupStatus(
        runtimeMode="constraint-native-runtime-v2",
        sqlitePath=str(store.path),
        workspaceRoot=str(root),
        trust=trust,
        localApiProtected=local_api_protected,
        sandboxAvailable=sandbox_available,
        sandboxReadContainment=sandbox_read_containment,
        sandboxCompatibilityGrants=sandbox_compatibility_grants,
        strictRunnerAvailable=strict_available,
        strictRunnerPath=strict_runner_path,
        strictSandboxUsable=strict_sandbox_usable,
        liveHermesEnabled=live_hermes_enabled,
        agents=preflights,
        checks=checks,
        latestProofPaths=latest_paths,
    )


def _preflight_or_placeholder(gateway: AgentGateway, agent_id: str) -> AgentPreflight:
    try:
        return gateway.preflight(agent_id)
    except AgentGatewayError as exc:
        adapter: AgentAdapter
        if agent_id == "hermes":
            adapter = "hermes-cli"
        elif agent_id == "claude-code":
            adapter = "claude-code-cli"
        elif agent_id == "codex-cli":
            adapter = "codex-cli"
        elif agent_id == "openclaw":
            adapter = "openclaw-gateway"
        else:
            adapter = "process-pty"
        return AgentPreflight(
            agentId=agent_id,
            kind=agent_id,
            adapter=adapter,
            executable="",
            executableFound=False,
            managedConfigSupported=False,
            fullContainmentAvailable=False,
            safetyWarnings=[str(exc)],
        )


def _agent_checks(preflights: list[AgentPreflight]) -> list[SetupCheck]:
    checks: list[SetupCheck] = []
    for preflight in preflights:
        found = preflight.executableFound
        full = preflight.fullContainmentAvailable
        healthy = preflight.gatewayHealthy if preflight.agentId in {"hermes", "openclaw"} else True
        if preflight.agentId == "openclaw" and not full:
            status = "warning"
            detail = "OpenClaw can be observed or mediated; full containment needs a registered launch command."
        elif found and full and healthy:
            status = "ready"
            detail = f"{preflight.agentId} can be launched through a managed config."
        elif found:
            status = "warning"
            detail = f"{preflight.agentId} executable is present, but one readiness signal needs attention."
        else:
            status = "blocked"
            detail = f"{preflight.agentId} executable was not found."
        checks.append(
            SetupCheck(
                id=f"agent-{preflight.agentId}",
                title=f"{preflight.agentId} Readiness",
                status=status,
                detail=detail,
                system=preflight.adapter,
                action=None if status == "ready" else "Open agent preflight",
            )
        )
    return checks


def _sandbox_detail(sandbox_available: bool, read_containment: str) -> str:
    if read_containment == "strict":
        return "sandbox-exec is available and the strict native runner passed without broad file-read-data grants."
    if read_containment == "compatibility":
        return "sandbox-exec is available; write/network containment is enforced and read containment is compatibility due to Python startup grants."
    if sandbox_available:
        return "sandbox-exec is available but plugin sandboxing is disabled; runtime will mark runs as policy-only."
    return "sandbox-exec was not found; runtime will mark runs as policy-only on this host."


def _strict_runner_detail(available: bool, runner_path: str | None, usable: bool) -> str:
    if usable:
        return f"Strict native runner passed sandbox probe: {runner_path}"
    if available:
        return f"Strict native runner was found but did not pass the strict sandbox probe: {runner_path}"
    return "Strict native runner has not been built or packaged yet."


def _latest_proof_paths(store: RunStore) -> dict[str, str | None]:
    latest: dict[str, str | None] = {"latest": None, "hermes": None, "claude-code": None, "codex-cli": None, "openclaw": None}
    for item in store.list_path_index_items():
        if latest["latest"] is None:
            latest["latest"] = item.pathKey
        subject = item.subject.lower()
        path_key = item.pathKey.lower()
        if latest["hermes"] is None and ("hermes" in subject or "hermes" in path_key):
            latest["hermes"] = item.pathKey
        if latest["claude-code"] is None and ("claude" in subject or "claude" in path_key):
            latest["claude-code"] = item.pathKey
        if latest["codex-cli"] is None and ("codex" in subject or "codex" in path_key):
            latest["codex-cli"] = item.pathKey
        if latest["openclaw"] is None and ("openclaw" in subject or "openclaw" in path_key):
            latest["openclaw"] = item.pathKey
    return latest
