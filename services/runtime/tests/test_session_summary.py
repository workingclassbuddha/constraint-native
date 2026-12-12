"""Attached CLI summaries use only signed, scoped counts and are never part of the proof itself."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from runtime.agents import AgentGateway, AgentGatewayError
from runtime.agents.session_summary import _format_summary
from runtime.schemas import AgentRegisterRequest, AgentStatus, InteractiveAgentStartRequest, PathEvent, PathEventType
from runtime.storage import RunStore


class TestSessionSummary(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        env = self.enterContext(patch.dict(os.environ, CNA_STATE_DIR=str(root / "private state"), CNA_TRUST_BACKEND="file"))
        for key in ("CNA_TRUST_PATH", "CNA_ED25519_SIGNING_KEY", "CNA_GOVERNANCE_SIGNING_KEY", "CNA_EGRESS_ALLOW"):
            env.pop(key, None)
        self.enterContext(patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=False))
        # The fixture process never opens MCP. Keep this terminal test independent of host socket support.
        self.enterContext(patch("runtime.agents.sessions.SessionBroker.start", autospec=True, side_effect=lambda broker: broker))
        repo = root / "repo"
        repo.mkdir()
        self.store = RunStore(root / "runtime.sqlite3")
        self.gateway = AgentGateway(store=self.store, workspace_root=repo)
        self.request = InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False)
        self.stdout, self.stderr = io.StringIO(), io.StringIO()

    def _launch(self, code=0, executable=sys.executable):
        agent = self.gateway.register_agent(AgentRegisterRequest(
            kind="generic", agentId="summary-agent", executable=executable, arguments=["-c", f"raise SystemExit({code})"],
        ))
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            return self.gateway.run_attached_interactive_session(agent.agentId, self.request)

    def test_attached_exit_keeps_commands_on_stderr_and_leaves_the_record_alone(self):
        session = self._launch()
        output = self.stderr.getvalue()
        self.assertEqual(session.status, AgentStatus.COMPLETED)
        self.assertIn("Completed (exit 0)", output)
        self.assertIn("no OS sandbox", output)
        self.assertIn("No tool calls recorded", output)
        self.assertIn("signatures verified locally", output)
        self.assertIn(session.capsulePath, output)
        self.assertIn(f"constraint-native blast-radius {session.sessionId}", output)
        self.assertIn(f"constraint-native report proof {session.pathKey}", output)
        self.assertNotIn("Export proof", self.stdout.getvalue())
        self.assertEqual(self.store.list_path_events(session.pathKey)[-1].action, "interactive:shutdown")

    def test_verifies_one_snapshot_and_never_echoes_tool_payloads(self):
        session = self._launch()
        for action, status in (("mcp:tools/list", "executed"), ("tool:a", "executed"), ("tool:b", "blocked"), ("tool:c", "quarantined"), ("tool:d", "UNTRUSTED")):
            self.store.append_path_event(PathEvent(
                runId=session.pathKey, sequence=self.store.next_path_sequence(session.pathKey),
                type=PathEventType.MCP_INVOCATION, subject="test", action=action,
                data={"status": status, "arguments": {"input": "UNTRUSTED\x1b[2J"}},
            ))
        output = _format_summary(self.store, session)
        self.assertIn("1 executed, 1 blocked, 1 quarantined, 1 unclassified", output)
        self.assertNotIn("UNTRUSTED", output)
        self.assertNotIn("\x1b", output)
        path = self.store.load_path(session.pathKey)
        path.events[-1].data["status"] = "executed"
        with patch.object(self.store, "load_path", return_value=path):
            untrusted = _format_summary(self.store, session)
        self.assertIn("Signature check failed", untrusted)
        self.assertNotIn("1 executed", untrusted)
        self.assertNotIn(".env filter", untrusted)

    def test_unavailable_record_keeps_failed_agent_exit_and_never_claims_zero_calls(self):
        with patch.object(self.store, "load_path", side_effect=OSError("PRIVATE")):
            session = self._launch(7)
        self.assertEqual(session.status, AgentStatus.FAILED)
        self.assertEqual(session.exitCode, 7)
        output = self.stderr.getvalue()
        self.assertIn("Failed (exit 7)", output)
        self.assertIn("MCP counts unknown", output)
        self.assertNotIn("No tool calls", output)
        self.assertNotIn("PRIVATE", output)

    def test_missing_executable_preserves_the_original_error_and_failure_record(self):
        with self.assertRaisesRegex(AgentGatewayError, "agent executable not found"):
            self._launch(executable="missing-cna-summary-executable")
        self.assertIn("Launch failed before the agent started", self.stderr.getvalue())
        self.assertIn("constraint-native report proof", self.stderr.getvalue())
        self.assertNotIn("Completed", self.stderr.getvalue())
