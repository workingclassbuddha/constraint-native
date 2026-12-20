"""Per-launch network selection and the local launch preview. Never change the parent environment."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .. import agent_sandbox
from ..egress import host_allowed
from .errors import AgentGatewayError


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _exact_hostname(value: str) -> str:
    host = value.strip().removesuffix(".")
    if host.isascii() and len(host) <= 253:
        labels = host.lower().split(".")
        if not labels[-1].isdigit() and all(_LABEL.fullmatch(label) for label in labels):
            return ".".join(labels)
    raise AgentGatewayError("Use one exact hostname per --allow-host, without a URL, port, IP address or wildcard.")


def launch_hosts(requested: list[str] | None, allow_unsandboxed: bool, *, offline: bool = False) -> tuple[str, ...]:
    """An explicit host list is a requirement. Environment-only settings retain their original semantics."""
    if offline:
        if requested is not None or allow_unsandboxed:
            raise AgentGatewayError("--offline cannot be used with --allow-host or --allow-unsandboxed.")
        if not agent_sandbox.macos_sandbox_expected() or not agent_sandbox.sandbox_exec_path():
            raise AgentGatewayError("--offline requires the macOS sandbox. This system cannot enforce offline mode.")
        return ()
    configured = [host.strip() for host in os.getenv("CNA_EGRESS_ALLOW", "").split(",") if host.strip()]
    if requested is None:
        return tuple(configured)
    if not requested:
        raise AgentGatewayError("An explicit allowlist needs at least one hostname.")
    if allow_unsandboxed:
        raise AgentGatewayError("--allow-host requires a sandbox. Remove --allow-unsandboxed.")
    hosts = tuple(dict.fromkeys(_exact_hostname(host) for host in requested))
    if configured and not all(host_allowed(host, configured) for host in hosts):
        raise AgentGatewayError("The requested hosts must be a subset of CNA_EGRESS_ALLOW.")
    if not agent_sandbox.macos_sandbox_expected() or not agent_sandbox.sandbox_exec_path():
        raise AgentGatewayError("--allow-host requires the macOS sandbox. This system cannot enforce the list.")
    return hosts


@dataclass(frozen=True)
class LaunchPreview:
    agent: str
    workspace: str
    files: int
    links: int
    envFiles: int
    excludedEnvFiles: int
    includeEnvFiles: bool
    executableFound: bool
    sandbox: str
    network: str
    allowedHosts: tuple[str, ...]
    nativeTools: str

    def describe(self) -> str:
        def safe(value: str) -> str:
            return value if value.isprintable() else ascii(value)

        def count(n: int, noun: str) -> str:
            return f"{n} {noun}" if n == 1 else f"{n} {noun}s"

        tools = {
            "disabled": "Disabled. Tool calls go through the gateway.",
            "sandboxed-by-agent": "Managed by the agent. These calls are outside the gateway proof.",
            "ungoverned": "Outside gateway control and recording.",
            "unknown": "Unverified. Do not assume the gateway records these calls.",
        }
        network = "Open. The agent process can connect to any host." if self.network == "open" else self.network
        lines = [
            f"Launch preview  |  {safe(self.agent)}",
            f"  Source        {safe(self.workspace)}",
            f"  Copy plan     {count(self.files, 'file')}, {count(self.links, 'link')}",
            f"  Agent binary  {'Found' if self.executableFound else 'Missing. Install the agent before launching.'}",
            f"  Sandbox       {self.sandbox}",
            f"  Network       {network}",
            f"  Built-ins     {tools.get(self.nativeTools, safe(self.nativeTools))}",
        ]
        if self.allowedHosts:
            lines.append("  Proxy hosts   " + ", ".join(safe(host) for host in self.allowedHosts))
        if self.network == "offline":
            lines.append("  Offline       Local tools only. Cloud models and upstream MCP servers will be unavailable.")
        if not self.includeEnvFiles:
            lines.append(f"  Excluded      .env and .env.* including aliases ({self.excludedEnvFiles} omitted from copy)")
        elif self.envFiles:
            lines.append(f"  Warning       {count(self.envFiles, 'environment file')} would be copied. Secrets in .env and .env.* will remain in the saved workspace.")
        if self.sandbox == "policy-only":
            lines.append("  Warning       Without an OS sandbox the agent may read original files directly.")
        lines.append("No agent started or files copied. Sandbox enforcement is checked at launch.")
        if self.executableFound:
            lines.append("Review the plan above. To launch with these settings, repeat the command without --preview.")
        return "\n".join(lines)
