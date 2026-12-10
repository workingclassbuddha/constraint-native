"""Per-adapter containment capabilities (Phase 2.1).

Each entry states what the adapter's launch configuration contains *today* and what that claim rests on.
Change an entry only together with the evidence in ``basis`` (a --help check, official docs, or a test).
"""

from __future__ import annotations

from .schemas import ContainmentCapabilities

_NO_OS_SANDBOX = "No OS sandbox wraps interactive agents yet (policy-only); a hostile process running as you can read any file you can."

_ADAPTERS: dict[str, ContainmentCapabilities] = {
    "claude-code-cli": ContainmentCapabilities(
        nativeTools="disabled",
        nativeToolsGoverned=True,
        fsRead="gateway-only",
        fsWrite="none",
        network="none-via-tools",
        basis=[
            'Launched with --tools "": Claude Code 2.1.332 --help says "" makes no built-in tools available (confirmed on macOS).',
            "--strict-mcp-config: only the managed Constraint Native MCP config is loaded.",
            "Gateway reads are confined to the capsule; the gateway offers no write or network tool.",
            "The agent process itself still talks to its model provider.",
            _NO_OS_SANDBOX,
        ],
    ),
    "codex-cli": ContainmentCapabilities(
        nativeTools="sandboxed-by-agent",
        nativeToolsGoverned=False,
        fsRead="unrestricted",
        fsWrite="agent-sandbox-blocked",
        network="agent-sandbox-blocked",
        basis=[
            "Launched with --sandbox read-only: Codex runs its shell under its own sandbox, which blocks writes and command network access (OpenAI Codex docs; not yet run on macOS here).",
            "Codex's sandbox deliberately does not confine reads to the workspace (OpenAI docs), so its shell can read files outside the capsule.",
            "Codex's built-in tools are not routed through the Constraint Native gateway or recorded in the proof.",
            _NO_OS_SANDBOX,
        ],
    ),
    "hermes-cli": ContainmentCapabilities(
        nativeTools="unknown",
        nativeToolsGoverned=None,
        fsRead="unknown",
        fsWrite="unknown",
        network="unknown",
        basis=[
            "Launched without --yolo (Hermes v0.22.5 --help: it would 'bypass all dangerous command approval prompts') and without --accept-hooks (managed config declares no hooks), so Hermes keeps its own approval prompts.",
            "Managed config sets empty toolsets; Hermes v0.22.5 --help doesn't say whether that disables the terminal/file/web tools (not yet verified), so built-in tools are treated as unknown.",
            _NO_OS_SANDBOX,
        ],
    ),
}

_UNGOVERNED = ContainmentCapabilities(
    nativeTools="ungoverned",
    nativeToolsGoverned=False,
    fsRead="unrestricted",
    fsWrite="unrestricted",
    network="unrestricted",
    basis=[
        "Arbitrary process: only its working directory (the capsule copy) and MCP config are managed; anything it does outside MCP is neither blocked nor recorded.",
        _NO_OS_SANDBOX,
    ],
)


def adapter_containment(adapter: str, interactive: bool = True) -> ContainmentCapabilities:
    capabilities = _ADAPTERS.get(adapter, _UNGOVERNED).model_copy(deep=True)
    if not interactive:
        # One-shot runs execute under the plugin sandbox where available; the containment report has the details.
        capabilities = capabilities.model_copy(update={"osSandbox": "see-containment-report"})
    return capabilities
