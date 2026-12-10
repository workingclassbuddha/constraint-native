"""Phase 2.5: policy bundles' explicit deny rules apply to live gateway calls (one policy engine, deny wins).

A bundle's *default* decision doesn't apply live: the MCP tool policy is the live default-deny for upstream tools,
and native reads stay governed by the capability grant. Claim C-G2.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from runtime.governance import sign_capability
from runtime.mcp_gateway import MCPGateway
from runtime.policy import install_policy_bundle
from runtime.schemas import CapabilityGrant, MCPServerRegisterRequest, MCPToolPolicyRequest, PolicyBundle, PolicyRule
from runtime.storage import RunStore

from tests.test_mcp_hardening import ECHO_TOOL, UPSTREAM


@pytest.fixture()
def env(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    workspace = tmp_path / "capsule"
    (workspace / "secrets").mkdir(parents=True)
    (workspace / "README.md").write_text("readme\n", encoding="utf-8")
    (workspace / "secrets" / "plan.txt").write_text("quarterly plan\n", encoding="utf-8")
    store = RunStore(tmp_path / "runtime.sqlite3")
    grant = sign_capability(CapabilityGrant(subject="agent:fixture", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."], budget={"maxCalls": 20, "remainingCalls": 20}))
    store.save_capability_grant(grant)
    return store, MCPGateway(store), grant, workspace, tmp_path


def _install(store: RunStore, rules: list[PolicyRule], bundle_id: str = "team.policy") -> None:
    install_policy_bundle(store, PolicyBundle(bundleId=bundle_id, name="Team policy", rules=rules, defaultDecision="deny"))


DENY_SECRETS = PolicyRule(ruleId="deny-secrets-dir", effect="deny", subjects=["*"], actions=["mcp.tool.call"], pathScopes=["secrets"], reason="secrets/ is off limits")


def test_bundle_deny_rule_blocks_a_live_native_read_and_is_labelled(env):
    store, gateway, grant, workspace, _tmp = env
    _install(store, [DENY_SECRETS])

    blocked = gateway.invoke_stdio_tool("agent_bundle", "workspace/read", {"path": "secrets/plan.txt"}, grant=grant, workspace=workspace)
    allowed = gateway.invoke_stdio_tool("agent_bundle", "workspace/read", {"path": "README.md"}, grant=grant, workspace=workspace)

    assert blocked.status == "blocked" and blocked.errorCode == "policy_bundle_denied"
    assert "quarterly plan" not in (blocked.output or "")
    assert allowed.status == "executed"
    event = store.list_path_events("agent_bundle")[0]
    assert event.policyDecision is not None
    assert event.policyDecision.policyBundleId == "team.policy"
    assert event.policyDecision.policyRuleId == "deny-secrets-dir"


def test_bundle_deny_survives_path_tricks(env):
    store, gateway, grant, workspace, _tmp = env
    _install(store, [DENY_SECRETS])

    result = gateway.invoke_stdio_tool("agent_bundle", "workspace/read", {"path": "docs/../secrets/./plan.txt"}, grant=grant, workspace=workspace)

    assert result.errorCode == "policy_bundle_denied"


def test_bundle_tool_rule_stops_an_upstream_call_before_it_runs(env):
    store, gateway, grant, _workspace, tmp_path = env
    script = tmp_path / "upstream.py"
    marker = repr(str(tmp_path / "ran.txt"))
    # Record only real tool calls (the gateway also starts the server to list its tools).
    script.write_text(UPSTREAM.replace('    elif method == "tools/call":\n', f'    elif method == "tools/call":\n        open({marker}, "a").write("called")\n'), encoding="utf-8")
    spec = tmp_path / "spec.json"
    import json

    spec.write_text(json.dumps({"tool": ECHO_TOOL, "output": "echo"}), encoding="utf-8")
    server = gateway.register_server(MCPServerRegisterRequest(serverId="local.spec", name="Spec", command=sys.executable, args=[str(script), str(spec)]))
    gateway.enable_server(server.serverId)
    approval = store.create_system_approval("mcp:local.spec:echo", "mcp.tool.policy", "test", ["test"])
    store.resolve_approval(approval.approvalId, True)
    gateway.set_tool_policy("upstream.local.spec:echo", MCPToolPolicyRequest(allowed=True, pathPolicies=["."], approvalId=approval.approvalId, maxCalls=5))
    _install(store, [PolicyRule(ruleId="deny-echo", effect="deny", subjects=["*"], actions=["mcp.tool.call"], riskTags=["tool:echo"], reason="echo is disabled by team policy")])

    result = gateway.invoke_stdio_tool("agent_bundle", "upstream.local.spec:echo", {"message": "hi"}, grant=grant, workspace=tmp_path)

    assert result.status == "blocked" and result.errorCode == "policy_bundle_denied"
    assert not (tmp_path / "ran.txt").exists(), "upstream tools/call ran despite the bundle deny"


def test_bundle_allow_rules_cannot_override_other_engines(env):
    store, gateway, grant, workspace, _tmp = env
    _install(store, [PolicyRule(ruleId="allow-everything", effect="allow", subjects=["*"], actions=["*"], reason="allow all")])

    escape = gateway.invoke_stdio_tool("agent_bundle", "workspace/read", {"path": "../outside.txt"}, grant=grant, workspace=workspace)
    write = gateway.invoke_stdio_tool("agent_bundle", "workspace/write", {"path": "x.txt", "content": "x"}, grant=grant, workspace=workspace)

    assert escape.status == "blocked"
    assert write.status == "blocked"


def test_default_bundle_does_not_block_ordinary_reads(env):
    store, gateway, grant, workspace, _tmp = env

    assert gateway.invoke_stdio_tool("agent_bundle", "workspace/read", {"path": "README.md"}, grant=grant, workspace=workspace).status == "executed"
