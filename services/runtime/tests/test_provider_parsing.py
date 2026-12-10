import json

from runtime.providers import AnthropicMessagesProvider, OpenAIResponsesProvider, safe_action_from_json


def proposal_json() -> str:
    return json.dumps(
        {
            "kind": "orient",
            "intent": "search first",
            "target": "TODO|BUG",
            "params": {"pattern": "TODO|BUG"},
            "expectedGain": 0.1,
            "expectedCost": 0.02,
            "riskTags": [],
            "requiresApproval": False,
        }
    )


def test_openai_stream_parser_accumulates_function_arguments():
    raw = proposal_json()
    proposal, deltas = OpenAIResponsesProvider.parse_stream_events(
        [
            {"type": "response.function_call_arguments.delta", "delta": raw[:30]},
            {"type": "response.function_call_arguments.delta", "delta": raw[30:]},
            {"type": "response.function_call_arguments.done", "arguments": raw},
        ]
    )

    assert proposal.kind == "orient"
    assert proposal.params["pattern"] == "TODO|BUG"
    assert deltas


def test_anthropic_tool_stream_parser_defers_until_full_json():
    raw = proposal_json()
    proposal, deltas = AnthropicMessagesProvider.parse_stream_events(
        [
            {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "name": "propose_action", "input": {}}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": raw[:12]}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": raw[12:]}},
            {"type": "content_block_stop", "index": 1},
        ]
    )

    assert proposal.kind == "orient"
    assert proposal.target == "TODO|BUG"
    assert deltas


def test_malformed_provider_json_recovers_to_approval_safe_action():
    proposal = safe_action_from_json('{"kind": "patch"', fallback_target="provider")

    assert proposal.kind == "ask_human"
    assert proposal.requiresApproval is True
    assert "provider_parse_error" in proposal.riskTags
