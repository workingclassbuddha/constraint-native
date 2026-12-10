"""Agent gateway package: launches agents inside a capsule, under policy, and records what they do.

Split from the former single ``agents.py`` (Phase 3 Task 2) with no behaviour change. Import from here; the
submodules are an internal layout:

- ``adapters``     what differs per agent adapter (kind, executable, env var, config, containment)
- ``gateway``      ``AgentGateway``: registry, preflight, prepare, sessions list, blast radius
- ``sessions``     session setup shared by every launch (capsule, broker, egress, OS sandbox, key isolation)
- ``interactive``  interactive PTY sessions
- ``headless``     one-shot runs
- ``environment``  what an agent process may see; canaries and redaction
- ``discovery``, ``config``, ``modes``, ``fixtures``, ``errors``  supporting pieces
"""

from __future__ import annotations

from .environment import AGENT_ENV_DENYLIST, AGENT_EXECUTABLE_ENV_VARS, ENV_KEY_VARIABLES, RELAY_ARGS, _agent_process_env, _canary_values
from .errors import AgentGatewayError
from .gateway import AgentGateway

__all__ = [
    "AGENT_ENV_DENYLIST",
    "AGENT_EXECUTABLE_ENV_VARS",
    "ENV_KEY_VARIABLES",
    "RELAY_ARGS",
    "AgentGateway",
    "AgentGatewayError",
    "_agent_process_env",
    "_canary_values",
]
