"""Finding agent executables and reporting their versions and health."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from ..schemas import (
    AgentManifest,
)
from ..storage import RunStore
from .adapters import adapter_for
from .environment import AGENT_EXECUTABLE_ENV_VARS




def _normalize_agent_id(agent_id: str) -> str:
    if agent_id in {"codex", "codex-cli"}:
        return "codex-cli"
    if agent_id in {"claude", "claude-code"}:
        return "claude-code"
    if agent_id in {"hermes", "hermes-cli"}:
        return "hermes"
    if agent_id in {"openclaw", "openclaw-gateway"}:
        return "openclaw"
    return agent_id



def _agent_id_from_executable(executable: str) -> str:
    stem = Path(executable).stem or "agent"
    return stem.lower().replace("_", "-")



def _detect_executable(name: str) -> str:
    override = os.getenv(AGENT_EXECUTABLE_ENV_VARS.get(name, ""))
    if override:
        return override
    return shutil.which(name) or name



def _executable_found(executable: str) -> bool:
    return bool(shutil.which(executable) or Path(executable).exists())



def _missing_executable_warning(manifest: AgentManifest) -> str:
    env_var = _executable_env_var_for_manifest(manifest)
    return f"Executable not found. Install the agent or set {env_var}."



def _executable_env_var_for_manifest(manifest: AgentManifest) -> str:
    if manifest.agentId == "codex-cli" or manifest.adapter == "codex-cli":
        return AGENT_EXECUTABLE_ENV_VARS["codex"]
    if manifest.agentId == "claude-code" or manifest.adapter == "claude-code-cli":
        return AGENT_EXECUTABLE_ENV_VARS["claude"]
    if manifest.agentId == "hermes" or manifest.adapter == "hermes-cli":
        return AGENT_EXECUTABLE_ENV_VARS["hermes"]
    if manifest.agentId == "openclaw" or manifest.adapter == "openclaw-gateway":
        return AGENT_EXECUTABLE_ENV_VARS["openclaw"]
    return "an explicit executable path"



def _agent_version(command: list[str]) -> str | None:
    try:
        result = subprocess.run(command, text=True, capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or result.stderr or "").strip().splitlines()
    return output[0][:120] if output else None



def _http_health(base_url: str) -> tuple[bool, str]:
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/health", timeout=1.5) as response:
            text = response.read(1200).decode("utf-8", errors="replace")
            return 200 <= response.status < 300, text
    except (OSError, urllib.error.URLError) as exc:
        return False, str(exc)



def _launchd_service_running(label: str) -> bool:
    try:
        result = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{label}"], text=True, capture_output=True, timeout=4, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and ("state = running" in result.stdout or re.search(r"\bpid\s*=\s*\d+", result.stdout) is not None)



def _kind_for_adapter(adapter: str) -> str:
    return adapter_for(adapter).kind



def _managed_profile_prepared(workspace_root: Path, agent_id: str) -> bool:
    return (workspace_root / ".cna" / "managed-profiles" / _normalize_agent_id(agent_id) / "manifest.json").exists()



def _latest_agent_path(store: RunStore, agent_id: str) -> str | None:
    normalized = _normalize_agent_id(agent_id)
    normalized_path = normalized.replace("-", "_")
    for item in store.list_path_index_items():
        subject = item.subject.lower()
        key = item.pathKey.lower()
        if item.category == "agent" and (f"agent:{normalized}" in subject or normalized_path in key):
            return item.pathKey
    return None



