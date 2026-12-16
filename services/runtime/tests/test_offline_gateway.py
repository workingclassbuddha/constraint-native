"""Offline MCP restrictions apply to one broker, even when other sessions share its database."""

import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from runtime.governance import sign_capability, verify_policy_signature
from runtime.mcp_gateway import MCPGateway, MCPGatewayError
from runtime.proof import verify_execution_path
from runtime.policy import install_policy_bundle
from runtime.schemas import CapabilityGrant, MCPServerManifest, MCPToolPolicy, PolicyBundle, PolicyRule
from runtime.session_broker import SessionBroker
from runtime.storage import RunStore


class TestOfflineGateway(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env = patch.dict(os.environ, CNA_STATE_DIR=str(root), CNA_TRUST_BACKEND="file", CNA_TRUST_PATH=str(root / "keys" / "trust.key"))
        env.start()
        self.addCleanup(env.stop)
        workspace = root / "workspace"
        workspace.mkdir()
        (workspace / "note.txt").write_text("local content", encoding="utf-8")
        self.store = RunStore(root / "db.sqlite3")
        self.store.save_mcp_server(MCPServerManifest(serverId="example", name="Example", command="unused", enabled=True))
        grant = sign_capability(CapabilityGrant(subject="agent:test", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."]))
        self.store.save_capability_grant(grant)
        self.broker = SessionBroker(self.store, "session", "offline", grant.grantId, workspace, "real_mcp_gateway", {}, offline=True)
        self.addCleanup(self.broker.stop)

    def request(self, method, **params):
        message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        reply = self.broker._answer(message)
        assert reply and "result" in reply, reply
        return reply["result"]

    def test_offline_inventory_and_local_read_leave_other_sessions_online(self):
        with patch("runtime.mcp_gateway._stdio_inventory", return_value=[{"name": "lookup"}]) as discover:
            names = {tool["name"] for tool in self.request("tools/list")["tools"]}
            assert names == {"workspace/read", "workspace/search", "workspace/write", "agent/output.scan", "proof/path.open"}
            result = self.request("tools/call", name="workspace_read", arguments={"path": "note.txt"})
            assert not result["isError"] and result["content"][0]["text"] == "local content"
            assert self.store.load_mcp_server("constraint.native") is None
            offline = MCPGateway(self.store, offline=True)
            assert [server.serverId for server in offline.list_servers()] == ["constraint.native"]
            assert not offline.list_tools("example")
            with self.assertRaises(MCPGatewayError):
                offline.refresh_server_tools("example")
            discover.assert_not_called()
            online = {tool.name for tool in MCPGateway(self.store).gateway_tools()}
            assert {"network/request", "upstream.example:lookup"} <= online
            discover.assert_called_once()

    def test_workspace_search_and_reads_share_the_same_file_boundary(self):
        workspace = self.broker.workspace
        (workspace / "docs").mkdir()
        (workspace / "docs/link.txt").symlink_to("../note.txt")
        (workspace / "docs/other").symlink_to("../missing")
        result = self.request("tools/call", name="workspace/search", arguments={"query": "local"})
        matches = json.loads(result["content"][0]["text"])["matches"]
        self.assertEqual({item["path"] for item in matches}, {"docs/link.txt", "note.txt"})
        self.assertEqual({item["text"] for item in matches}, {"local content"})
        read = self.request("tools/call", name="workspace/read", arguments={"path": "docs/link.txt"})
        self.assertEqual(read["content"][0]["text"], "local content")
        outside = workspace.parent / "nonproject.txt"
        outside.write_text("local fixture", encoding="utf-8")
        (workspace / "docs/unrelated").symlink_to(outside)
        for name, args in (("workspace/read", {"path": "docs/unrelated"}), ("workspace/search", {"query": "fixture"})):
            response = self.request("tools/call", name=name, arguments=args)
            self.assertNotIn("local fixture", str(response))
            if name == "workspace/read":
                self.assertTrue(response["isError"])
            else:
                self.assertEqual(json.loads(response["content"][0]["text"])["matches"], [])

    def test_file_rules_are_recorded_before_any_file_is_opened(self):
        rule = PolicyRule(ruleId="local-only", effect="deny", subjects=["*"], actions=["mcp.tool.call"], pathScopes=["private"])
        install_policy_bundle(self.store, PolicyBundle(bundleId="test.project", name="Project", rules=[rule]))
        with patch.object(self.broker._gateway, "_native_tool_result") as operation:
            for name in ("workspace/read", "workspace/search"):
                reply = self.request("tools/call", name=name, arguments={"path": "docs/../private/note.txt", "query": "local"})
                self.assertTrue(reply["isError"])
                self.assertEqual(reply["content"][0]["text"], "policy_bundle_denied")
            operation.assert_not_called()
        path = self.store.load_path("offline")
        self.assertEqual(len(path.events), 2)
        self.assertTrue(verify_execution_path(path).valid)
        for event in path.events:
            self.assertEqual(event.policyDecision.policyRuleId, "local-only")
            self.assertEqual(event.policyDecision.policyBundleId, "test.project")

    def test_denials_are_signed_without_upstream_discovery_or_execution(self):
        policy = MCPToolPolicy(toolId="constraint.native:network/request", serverId="constraint.native", toolName="network/request", allowed=True)
        self.store.save_mcp_tool_policy(policy)
        with patch("runtime.mcp_gateway._stdio_inventory") as discover, patch("runtime.mcp_gateway._stdio_tool_call") as execute:
            for name in ("network/request", "network_request", "upstream.example:lookup", "unknown"):
                response = self.request("tools/call", name=name, arguments={"url": "https://example.invalid"})
                assert response["isError"]
                assert response["content"][0]["text"] == ("network_denied" if name.startswith("network") else "offline_denied")
            discover.assert_not_called()
            execute.assert_not_called()
        assert self.store.load_mcp_tool_policy(policy.toolId) == policy
        path = self.store.load_path("offline")
        assert path is not None and len(path.events) == 4 and verify_execution_path(path).valid
        for event in path.events:
            assert event.data["status"] == "blocked"
            assert event.policyDecision and not event.policyDecision.allowed and verify_policy_signature(event.policyDecision)
