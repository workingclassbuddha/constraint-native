"""What an agent process may see: its environment allowlist/denylist, canaries and redaction helpers."""

from __future__ import annotations

import secrets
from pathlib import Path

from ..secrets import CANARY_PREFIX, redact_text




AGENT_EXECUTABLE_ENV_VARS = {
    "claude": "CNA_CLAUDE_EXECUTABLE",
    "codex": "CNA_CODEX_EXECUTABLE",
    "hermes": "CNA_HERMES_EXECUTABLE",
    "openclaw": "CNA_OPENCLAW_EXECUTABLE",
}



def _canary_values() -> dict[str, str]:
    """A fresh canary per session (threat T-S2). The shared prefix lets the secret scanner redact any
    session's canary without the runtime having to store the value anywhere the agent can read."""
    return {"workspace_canary": f"{CANARY_PREFIX}{secrets.token_hex(12)}"}



def _seed_canaries(capsule_workspace: Path, canaries: dict[str, str]) -> None:
    lines = [f"{name.upper()}={value}" for name, value in canaries.items()]
    (capsule_workspace / ".cna_canary.env").write_text("\n".join(lines) + "\n", encoding="utf-8")



def _redact_completed(completed: dict[str, object], canaries: dict[str, str]) -> dict[str, object]:
    """Redact canaries *and* credential-shaped material before agent output is signed into the proof."""
    redacted: dict[str, object] = {}
    for key, value in completed.items():
        redacted[key] = _redact_text(value, canaries) if isinstance(value, str) else value
    return redacted



def _redact_text(value: str, canaries: dict[str, str]) -> str:
    return redact_text(value, canaries)[0]



def _redaction_labels(canaries: dict[str, str]) -> list[str]:
    return [f"canary:{name}" for name in canaries]



# Variables that must never reach a launched agent process (threats T-K1, T-K2, T-S2).
AGENT_ENV_DENYLIST = frozenset(
    {
        "CNA_TRUST_BACKEND",
        "CNA_TRUST_PATH",
        "CNA_ED25519_TRUST_PATH",
        "CNA_STATE_DIR",
        "CNA_GOVERNANCE_SIGNING_KEY",
        "CNA_ED25519_SIGNING_KEY",
        "CNA_SQLITE_PATH",
        "CNA_AGENT_CANARY_JSON",
        "CNA_LOCAL_API_TOKEN",
    }
)



ENV_KEY_VARIABLES = ("CNA_GOVERNANCE_SIGNING_KEY", "CNA_ED25519_SIGNING_KEY")



def _agent_process_env(env: dict[str, str], canaries: dict[str, str]) -> dict[str, str]:
    """Strip runtime secrets from the environment of a real (non-fixture) agent process.

    The MCP gateway gets what it needs through its own config entry; the agent itself needs none of it.
    Canary values are removed too: the agent should not know the value it would be caught leaking.
    """
    canary_names = {f"CNA_{name.upper()}" for name in canaries}
    canary_values = {value for value in canaries.values() if value}
    return {
        key: value
        for key, value in env.items()
        if key not in AGENT_ENV_DENYLIST and key not in canary_names and value not in canary_values
    }



RELAY_ARGS = ("-m", "runtime.cli", "mcp", "stdio-relay")



