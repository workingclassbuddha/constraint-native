from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .schemas import ActionKind, ActionProposal, ConstraintSnapshot, ProviderConfig


@dataclass
class AgentMemory:
    searched: bool = False
    search_results: list[str] = field(default_factory=list)
    read_files: dict[str, str] = field(default_factory=dict)
    patch_applied: bool = False
    tests_passed: bool = False
    induced_failure_used: bool = False
    pending_recovery: ActionKind | None = None
    last_failed: bool = False
    recovery_since_failure: bool = False
    artifacts: list[str] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)

    @property
    def context_files(self) -> int:
        return len(self.read_files)


@dataclass
class ProviderResult:
    proposal: ActionProposal
    deltas: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


class ProviderConfigurationError(RuntimeError):
    pass


PARAM_KEYS = ("path", "pattern", "command", "name", "content", "unifiedDiff", "url")


def proposal_tool_parameters_schema() -> dict[str, Any]:
    params_schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {key: {"type": ["string", "null"]} for key in PARAM_KEYS},
        "required": list(PARAM_KEYS),
    }
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "kind": {"type": "string", "enum": [item.value for item in ActionKind]},
            "intent": {"type": "string"},
            "target": {"type": "string"},
            "params": params_schema,
            "expectedGain": {"type": "number", "minimum": 0, "maximum": 1},
            "expectedCost": {"type": "number", "minimum": 0, "maximum": 1},
            "riskTags": {"type": "array", "items": {"type": "string"}},
            "requiresApproval": {"type": "boolean"},
        },
        "required": [
            "kind",
            "intent",
            "target",
            "params",
            "expectedGain",
            "expectedCost",
            "riskTags",
            "requiresApproval",
        ],
    }


def provider_prompt(task: str, cwd: str, snapshot: ConstraintSnapshot, memory: AgentMemory) -> str:
    read_files = ", ".join(sorted(memory.read_files)) or "none"
    search_results = "\n".join(memory.search_results[:24]) or "none"
    constraints = snapshot.model_dump(mode="json", by_alias=True)
    return (
        "You are the proposal-only planning model for a local coding agent runtime.\n"
        "Return exactly one propose_action tool call. Do not claim you executed tools.\n"
        "The runtime owns gates, shell, patches, tests, recovery, and final trace.\n"
        "Prefer high autonomy: read/search/test/small patch proposals are normal; ask_human only for real blockers.\n\n"
        f"Task: {task}\n"
        f"Runtime cwd: {cwd}\n"
        f"Constraint snapshot: {json.dumps(constraints, sort_keys=True)}\n"
        f"Read files: {read_files}\n"
        f"Search results:\n{search_results}\n\n"
        "Patch actions must provide params.unifiedDiff when possible. Shell checks must be allowlisted tests/builds.\n"
    )


def parse_action_payload(payload: dict[str, Any], fallback_target: str = "provider") -> ActionProposal:
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    payload = {**payload, "params": {key: value for key, value in params.items() if value is not None}}
    if "riskTags" not in payload or payload["riskTags"] is None:
        payload["riskTags"] = []
    if "requiresApproval" not in payload:
        payload["requiresApproval"] = False
    return ActionProposal.model_validate(payload)


def safe_action_from_json(raw: str, fallback_target: str = "provider") -> ActionProposal:
    try:
        payload = json.loads(raw)
        if isinstance(payload, dict) and "arguments" in payload and isinstance(payload["arguments"], str):
            payload = json.loads(payload["arguments"])
        if not isinstance(payload, dict):
            raise ValueError("proposal JSON must be an object")
        return parse_action_payload(payload, fallback_target=fallback_target)
    except Exception as exc:
        return ActionProposal(
            kind=ActionKind.ASK_HUMAN,
            intent=f"provider returned malformed proposal JSON and runtime refused to execute it: {exc}",
            target=fallback_target,
            expectedGain=0.0,
            expectedCost=0.0,
            riskTags=["provider_parse_error"],
            requiresApproval=True,
        )


class MockPlanner:
    name = "mock"

    def __init__(self, config: ProviderConfig | None = None) -> None:
        self.config = config or ProviderConfig(provider="mock")

    def propose(self, task: str, cwd: str, snapshot: ConstraintSnapshot, memory: AgentMemory) -> ActionProposal:
        if memory.pending_recovery:
            return self._recovery_proposal(memory, task)

        if snapshot.lambda_ < 0.34:
            return self._orient(task)
        if snapshot.gamma < 0.34:
            return self._bind(memory, cwd)
        if snapshot.theta < 0.28:
            return ActionProposal(
                kind=ActionKind.REST,
                intent="restore execution reserve before another high-cost action",
                target="runtime reserve",
                expectedGain=0.08,
                expectedCost=0.01,
            )
        if snapshot.mirror < 0.16 or snapshot.scar > 0.62:
            return ActionProposal(
                kind=ActionKind.WITHDRAW,
                intent="reduce blast radius after low mirror or rising scar",
                target="agent loop",
                expectedGain=0.07,
                expectedCost=0.01,
            )

        if not memory.searched:
            return self._orient(task)

        unread = self._next_unread(memory, cwd)
        if unread and memory.context_files < 2:
            return self._bind(memory, cwd)

        if not memory.patch_applied:
            patch = self._patch_opportunity(memory)
            if patch:
                return patch
            if unread:
                return self._bind(memory, cwd)
            return ActionProposal(
                kind=ActionKind.FINISH,
                intent="finish with a trace summary because no deterministic patch opportunity was found",
                target="run-summary.md",
                params={"name": "run-summary.md", "content": self._summary(task, memory, "No patch opportunity found.")},
                expectedGain=0.04,
                expectedCost=0.02,
            )

        if memory.last_failed and not memory.recovery_since_failure:
            return ActionProposal(
                kind=ActionKind.WITHDRAW,
                intent="recover after a failed verification command before retrying",
                target="verification loop",
                expectedGain=0.08,
                expectedCost=0.01,
            )

        if not memory.tests_passed:
            if self._wants_induced_failure(task) and not memory.induced_failure_used:
                return ActionProposal(
                    kind=ActionKind.TEST,
                    intent="run an intentionally bad check once to exercise recovery handling",
                    target="tests/test_missing.py",
                    params={"command": f"{sys.executable} -m pytest tests/test_missing.py"},
                    expectedGain=0.02,
                    expectedCost=0.08,
                    riskTags=["verification", "induced_failure"],
                )
            return ActionProposal(
                kind=ActionKind.TEST,
                intent="run the fixture test suite after the patch",
                target="pytest",
                params={"command": f"{sys.executable} -m pytest"},
                expectedGain=0.16,
                expectedCost=0.1,
                riskTags=["verification"],
            )

        return ActionProposal(
            kind=ActionKind.FINISH,
            intent="write the auditable completion artifact",
            target="run-summary.md",
            params={"name": "run-summary.md", "content": self._summary(task, memory, "Tests passed.")},
            expectedGain=0.08,
            expectedCost=0.02,
        )

    def _recovery_proposal(self, memory: AgentMemory, task: str) -> ActionProposal:
        action = memory.pending_recovery
        memory.pending_recovery = None
        if action == ActionKind.ORIENT:
            return self._orient(task)
        if action == ActionKind.BIND:
            return self._bind(memory, ".")
        if action == ActionKind.WITHDRAW:
            return ActionProposal(
                kind=ActionKind.WITHDRAW,
                intent="step back and preserve viability before continuing",
                target="agent loop",
                expectedGain=0.07,
                expectedCost=0.01,
            )
        return ActionProposal(
            kind=ActionKind.REST,
            intent="restore reserve before another high-cost action",
            target="runtime reserve",
            expectedGain=0.08,
            expectedCost=0.01,
        )

    def _orient(self, task: str) -> ActionProposal:
        pattern = self._task_pattern(task)
        return ActionProposal(
            kind=ActionKind.ORIENT,
            intent="locate relevant source and test evidence before acting",
            target=pattern,
            params={"pattern": pattern},
            expectedGain=0.1,
            expectedCost=0.03,
        )

    def _bind(self, memory: AgentMemory, cwd: str) -> ActionProposal:
        target = self._next_unread(memory, cwd) or "README.md"
        return ActionProposal(
            kind=ActionKind.BIND,
            intent="bind the current plan to a concrete file",
            target=target,
            params={"path": target},
            expectedGain=0.11,
            expectedCost=0.035,
        )

    def _next_unread(self, memory: AgentMemory, cwd: str) -> str | None:
        del cwd
        ranked = sorted(memory.search_results, key=self._path_rank)
        for path in ranked:
            if path not in memory.read_files:
                return path
        return None

    def _path_rank(self, path: str) -> tuple[int, str]:
        if "test" in path:
            return (0, path)
        if path.endswith((".py", ".ts", ".tsx", ".js")):
            return (1, path)
        return (2, path)

    def _patch_opportunity(self, memory: AgentMemory) -> ActionProposal | None:
        for path, text in memory.read_files.items():
            if "return a - b" in text:
                return ActionProposal(
                    kind=ActionKind.PATCH,
                    intent="replace the incorrect subtraction with addition",
                    target=path,
                    params={"path": path, "find": "return a - b", "replace": "return a + b"},
                    expectedGain=0.2,
                    expectedCost=0.14,
                    riskTags=["write", "source_change"],
                )
            if "TODO_BUG" in text:
                return ActionProposal(
                    kind=ActionKind.PATCH,
                    intent="resolve a deterministic TODO_BUG marker",
                    target=path,
                    params={"path": path, "find": "TODO_BUG", "replace": "fixed"},
                    expectedGain=0.14,
                    expectedCost=0.12,
                    riskTags=["write", "source_change"],
                )
        return None

    def _task_pattern(self, task: str) -> str:
        tokens = [token for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", task) if token.lower() not in {"the", "and", "with", "from"}]
        if any(token.lower() in {"bug", "fix", "test", "pytest", "calculator"} for token in tokens):
            return "def |return |assert |TODO|BUG|test_"
        return "|".join(tokens[:4]) or "TODO|FIXME|def |class "

    def _wants_induced_failure(self, task: str) -> bool:
        lowered = task.lower()
        return "induced" in lowered or "recover" in lowered

    def _summary(self, task: str, memory: AgentMemory, ending: str) -> str:
        files = ", ".join(sorted(memory.read_files)) or "none"
        artifacts = ", ".join(memory.artifacts) or "none"
        return f"# Constraint-Native Run Summary\n\nTask: {task}\n\nRead files: {files}\n\nArtifacts: {artifacts}\n\nResult: {ending}\n"


class OpenAIResponsesProvider:
    name = "openai"

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config
        self.model = config.model or os.getenv("CNA_OPENAI_MODEL")
        self.api_key = os.getenv("OPENAI_API_KEY")
        if not self.model:
            raise ProviderConfigurationError("CNA_OPENAI_MODEL is required for live OpenAI runs")
        if not self.api_key:
            raise ProviderConfigurationError("OPENAI_API_KEY is required for live OpenAI runs")

    def propose(self, task: str, cwd: str, snapshot: ConstraintSnapshot, memory: AgentMemory) -> ProviderResult:
        body = {
            "model": self.model,
            "input": provider_prompt(task, cwd, snapshot, memory),
            "stream": True,
            "temperature": self.config.temperature,
            "max_output_tokens": self.config.maxTokens,
            "tools": [
                {
                    "type": "function",
                    "name": "propose_action",
                    "description": "Return one structured local-agent action proposal. The runtime executes and gates it.",
                    "parameters": proposal_tool_parameters_schema(),
                    "strict": True,
                }
            ],
            "tool_choice": {"type": "function", "name": "propose_action"},
        }
        request = urllib.request.Request(
            "https://api.openai.com/v1/responses",
            data=json.dumps(body).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:  # noqa: S310 - HTTPS official provider endpoint.
                payloads = list(iter_sse_payloads(response))
        except (OSError, urllib.error.HTTPError) as exc:
            raise ProviderConfigurationError(f"OpenAI Responses API request failed: {exc}") from exc
        proposal, deltas = self.parse_stream_events(payloads, fallback_target=cwd)
        return ProviderResult(proposal=proposal, deltas=deltas, raw={"events": payloads[-20:]})

    @staticmethod
    def parse_stream_events(events: Iterable[dict[str, Any] | str], fallback_target: str = "openai") -> tuple[ActionProposal, list[str]]:
        argument_parts: list[str] = []
        text_parts: list[str] = []
        deltas: list[str] = []

        for event in events:
            payload = json.loads(event) if isinstance(event, str) else event
            event_type = str(payload.get("type") or "")
            if event_type == "response.function_call_arguments.delta":
                delta = str(payload.get("delta") or "")
                argument_parts.append(delta)
                if delta:
                    deltas.append(delta)
            elif event_type == "response.function_call_arguments.done":
                raw = str(payload.get("arguments") or "".join(argument_parts))
                return safe_action_from_json(raw, fallback_target), deltas
            elif event_type in {"response.output_item.done", "response.output_item.added"}:
                item = payload.get("item") or payload.get("output_item") or {}
                if item.get("type") == "function_call" and item.get("name") == "propose_action":
                    raw = str(item.get("arguments") or "".join(argument_parts))
                    return safe_action_from_json(raw, fallback_target), deltas
            elif event_type.endswith(".delta") and isinstance(payload.get("delta"), str):
                text_parts.append(str(payload["delta"]))

        if argument_parts:
            return safe_action_from_json("".join(argument_parts), fallback_target), deltas
        return safe_action_from_json("".join(text_parts), fallback_target), deltas


class AnthropicMessagesProvider:
    name = "anthropic"

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config
        self.model = config.model or os.getenv("CNA_ANTHROPIC_MODEL")
        self.api_key = os.getenv("ANTHROPIC_API_KEY")
        if not self.model:
            raise ProviderConfigurationError("CNA_ANTHROPIC_MODEL is required for live Anthropic runs")
        if not self.api_key:
            raise ProviderConfigurationError("ANTHROPIC_API_KEY is required for live Anthropic runs")

    def propose(self, task: str, cwd: str, snapshot: ConstraintSnapshot, memory: AgentMemory) -> ProviderResult:
        body = {
            "model": self.model,
            "max_tokens": self.config.maxTokens,
            "temperature": self.config.temperature,
            "stream": True,
            "messages": [{"role": "user", "content": provider_prompt(task, cwd, snapshot, memory)}],
            "tools": [
                {
                    "name": "propose_action",
                    "description": "Return one structured local-agent action proposal. The runtime executes and gates it.",
                    "input_schema": proposal_tool_parameters_schema(),
                }
            ],
            "tool_choice": {"type": "tool", "name": "propose_action"},
        }
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        if os.getenv("CNA_ANTHROPIC_FINE_GRAINED_TOOLS") == "1":
            headers["anthropic-beta"] = "fine-grained-tool-streaming-2025-05-14"
        request = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:  # noqa: S310 - HTTPS official provider endpoint.
                payloads = list(iter_sse_payloads(response))
        except (OSError, urllib.error.HTTPError) as exc:
            raise ProviderConfigurationError(f"Anthropic Messages API request failed: {exc}") from exc
        proposal, deltas = self.parse_stream_events(payloads, fallback_target=cwd)
        return ProviderResult(proposal=proposal, deltas=deltas, raw={"events": payloads[-20:]})

    @staticmethod
    def parse_stream_events(events: Iterable[dict[str, Any] | str], fallback_target: str = "anthropic") -> tuple[ActionProposal, list[str]]:
        tool_blocks: dict[int, dict[str, Any]] = {}
        text_parts: list[str] = []
        deltas: list[str] = []

        for event in events:
            payload = json.loads(event) if isinstance(event, str) else event
            event_type = str(payload.get("type") or "")
            index = int(payload.get("index") or 0)
            if event_type == "content_block_start":
                block = payload.get("content_block") or {}
                if block.get("type") == "tool_use":
                    initial_input = block.get("input")
                    tool_blocks[index] = {
                        "name": block.get("name"),
                        "parts": [json.dumps(initial_input)] if initial_input else [],
                    }
            elif event_type == "content_block_delta":
                delta = payload.get("delta") or {}
                if delta.get("type") == "input_json_delta":
                    partial = str(delta.get("partial_json") or "")
                    tool_blocks.setdefault(index, {"name": "propose_action", "parts": []})["parts"].append(partial)
                    if partial:
                        deltas.append(partial)
                elif delta.get("type") == "text_delta":
                    text_parts.append(str(delta.get("text") or ""))

        for block in tool_blocks.values():
            if block.get("name") == "propose_action":
                return safe_action_from_json("".join(block["parts"]), fallback_target), deltas
        return safe_action_from_json("".join(text_parts), fallback_target), deltas


def iter_sse_payloads(response: Any) -> Iterable[dict[str, Any]]:
    event_data: list[str] = []
    while True:
        raw_line = response.readline()
        if not raw_line:
            break
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            if event_data:
                joined = "\n".join(event_data)
                event_data.clear()
                if joined and joined != "[DONE]":
                    try:
                        yield json.loads(joined)
                    except json.JSONDecodeError:
                        yield {"type": "malformed_sse", "text": joined}
            continue
        if line.startswith("data:"):
            event_data.append(line.removeprefix("data:").strip())


def provider_from_config(config: ProviderConfig):
    provider = config.provider
    if provider == "live":
        provider = os.getenv("CNA_LIVE_PROVIDER_NAME", "openai")  # compatibility with older /runs/mock shape.
    if provider == "mock":
        return MockPlanner(config)
    if provider == "openai":
        return OpenAIResponsesProvider(config.model_copy(update={"provider": "openai", "live": True}))
    if provider == "anthropic":
        return AnthropicMessagesProvider(config.model_copy(update={"provider": "anthropic", "live": True}))
    raise ProviderConfigurationError(f"unknown provider: {provider}")


class LivePlannerAdapter(MockPlanner):
    """Compatibility shim for older imports. New code should use provider_from_config."""

    def __init__(self) -> None:
        super().__init__(ProviderConfig(provider="live", live=True, model=os.getenv("CNA_OPENAI_MODEL") or os.getenv("CNA_ANTHROPIC_MODEL")))
        self.enabled = os.getenv("CNA_LIVE_PROVIDER") == "1"

    def propose(self, task: str, cwd: str, snapshot: ConstraintSnapshot, memory: AgentMemory) -> ActionProposal:
        if not self.enabled:
            return super().propose(task, cwd, snapshot, memory)
        provider = os.getenv("CNA_LIVE_PROVIDER_NAME", "live-provider")
        return ActionProposal(
            kind=ActionKind.ASK_HUMAN,
            intent=f"{provider} compatibility adapter is enabled; use provider=openai or provider=anthropic for live runs",
            target=str(Path(cwd).resolve()),
            expectedGain=0.0,
            expectedCost=0.0,
            riskTags=["live_provider", "approval_required"],
            requiresApproval=True,
        )
