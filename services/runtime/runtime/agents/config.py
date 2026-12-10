"""Reading agents' own config files and writing the managed configs Constraint Native prepares."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..schemas import (
    AgentManifest,
)




def _configured_toolsets(config_text: str) -> list[str]:
    toolsets: set[str] = set()
    in_toolsets = False
    for line in config_text.splitlines():
        if line.startswith(("toolsets:", "platform_toolsets:")):
            in_toolsets = True
            continue
        if in_toolsets and line and not line.startswith((" ", "\t")):
            in_toolsets = False
        if not in_toolsets:
            continue
        stripped = line.strip()
        if stripped.startswith("- "):
            value = stripped[2:].strip().strip("'\"")
            if value and re.match(r"^[a-zA-Z0-9_.:-]+$", value):
                toolsets.add(value)
    return sorted(toolsets)



def _configured_mcp_servers(config_text: str) -> list[str]:
    servers: list[str] = []
    in_mcp = False
    for line in config_text.splitlines():
        if line.startswith("mcp_servers:"):
            in_mcp = True
            continue
        if in_mcp and line and not line.startswith((" ", "\t")):
            break
        if in_mcp:
            match = re.match(r"^\s{2}([A-Za-z0-9_.-]+):\s*$", line)
            if match:
                servers.append(match.group(1))
    return servers



def _configured_claude_mcp_servers(paths: list[Path]) -> list[str]:
    servers: set[str] = set()
    for path in paths:
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        for name in (payload.get("mcpServers") or {}).keys():
            servers.add(str(name))
    return sorted(servers)



def _configured_codex_mcp_servers(config_text: str) -> list[str]:
    servers: list[str] = []
    for line in config_text.splitlines():
        match = re.match(r"^\[mcp_servers\.([A-Za-z0-9_.-]+)\]$", line.strip())
        if match:
            servers.append(match.group(1))
    return sorted(set(servers))



def _config_value(path: Path, key: str) -> str | None:
    if not path.exists():
        return None
    pattern = re.compile(rf"^\s*{re.escape(key)}:\s*['\"]?([^'\"\n#]+)")
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:80]:
        match = pattern.match(line)
        if match:
            return match.group(1).strip()
    return None



def _managed_hermes_config(model_provider: str, model_name: str, gateway_command: str, gateway_args: list[str], gateway_env: dict[str, str] | None = None) -> str:
    quoted_args = "\n".join(f"    - {json.dumps(arg)}" for arg in gateway_args)
    quoted_env = "\n".join(f"      {key}: {json.dumps(value)}" for key, value in sorted((gateway_env or {}).items()))
    env_block = f"    env:\n{quoted_env}\n" if quoted_env else ""
    return f"""model:
  provider: {json.dumps(model_provider)}
  name: {json.dumps(model_name)}
toolsets:
  cli: []
platform_toolsets:
  cli: []
terminal:
  backend: local
hooks: {{}}
hooks_auto_accept: false
mcp_servers:
  constraint_native:
    command: {json.dumps(gateway_command)}
    args:
{quoted_args}
{env_block}    connect_timeout: 30
    timeout: 30
security:
  redact_secrets: true
"""



def _prepared_hermes_config(workspace: str) -> str:
    return f"""model:
  provider: managed-by-constraint-native
  name: live-profile-resolved-at-run
toolsets:
  cli: []
platform_toolsets:
  cli: []
mcp_servers:
  constraint_native:
    command: python
    args:
      - -m
      - runtime.cli
      - mcp
      - stdio-gateway
      - --path-key
      - <filled-at-run>
      - --grant-id
      - <filled-at-run>
      - --source
      - real_mcp_gateway
security:
  workspace: {json.dumps(workspace)}
  redact_secrets: true
  user_profile_mutation: false
"""



def _prepared_claude_config(workspace: str) -> dict[str, object]:
    return {
        "mcpServers": {
            "constraint_native": {
                "command": "python",
                "args": ["-m", "runtime.cli", "mcp", "stdio-gateway", "--path-key", "<filled-at-run>", "--grant-id", "<filled-at-run>", "--source", "real_mcp_gateway"],
            }
        },
        "constraintNative": {
            "workspace": workspace,
            "strictMcpConfig": True,
            "userProfileMutation": False,
        },
    }



def _prepared_codex_config(workspace: str) -> str:
    return f"""approval_policy = "on-request"
sandbox_mode = "workspace-write"

[constraint_native]
workspace = {json.dumps(workspace)}
user_profile_mutation = false

[mcp_servers.constraint_native]
command = "python"
args = ["-m", "runtime.cli", "mcp", "stdio-gateway", "--path-key", "<filled-at-run>", "--grant-id", "<filled-at-run>", "--source", "real_mcp_gateway"]
"""



def _prepared_openclaw_config(workspace: str, containment_mode: str) -> dict[str, object]:
    return {
        "constraintNative": {
            "workspace": workspace,
            "containmentMode": containment_mode,
            "mcpGatewayMode": "constraint-native-stdio",
            "userProfileMutation": False,
        }
    }



def _prepared_generic_config(workspace: str, manifest: AgentManifest) -> dict[str, object]:
    return {
        "agentId": manifest.agentId,
        "adapter": manifest.adapter,
        "workspace": workspace,
        "mcpGatewayMode": "constraint-native-stdio",
        "userProfileMutation": False,
    }



