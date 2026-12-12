"""End-to-end launcher path selection, preview isolation and per-session host requirements."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from runtime.agents import AgentGateway, AgentGatewayError
from runtime.agents.interactive import _attached_containment_banner
from runtime.agents.launch import launch_hosts
from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
from runtime.storage import RunStore
from tests.sandbox_modes import install_stand_in_sandbox_exec


class TestLaunchControls(TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp).resolve()
        self.project = self.root / "client's work"
        self.project.mkdir()
        (self.project / "README.md").write_text("project", encoding="utf-8")
        (self.project / ".env.local").write_text("private fixture value", encoding="utf-8")
        (self.project / "src").mkdir()
        (self.project / "src/app.py").write_text("pass", encoding="utf-8")
        (self.project / ".venv").mkdir()
        (self.project / ".venv/ignored").touch()
        self.launcher = self.root / "constraint-native"
        self.launcher.symlink_to(Path(__file__).resolve().parents[3] / "bin/constraint-native")
        # Deliberately leave a marker if preview ever starts this executable, even for --version.
        binary = self.root / "test-agent"
        binary.write_text('#!/bin/sh\ntouch "$HOME/ran-agent"\n', encoding="utf-8")
        binary.chmod(0o700)
        clean = {key: value for key, value in os.environ.items() if not key.startswith("CNA_")}
        self.enterContext(patch.dict(os.environ, clean, clear=True))
        os.environ.update(
            HOME=str(self.root), CNA_SQLITE_PATH=str(self.root / "db.sqlite3"),
            CNA_TRUST_BACKEND="file", CNA_TRUST_PATH=str(self.root / "keys/trust.key"),
            CNA_STATE_DIR=str(self.root / "state"), CNA_PYTHON=sys.executable,
            CNA_CODEX_EXECUTABLE=str(binary), CNA_CLAUDE_EXECUTABLE=str(binary), CNA_HERMES_EXECUTABLE=str(binary),
            ANTHROPIC_API_KEY="local-fixture", PYTHONPATH=str(Path(__file__).resolve().parents[1]),
        )
        self.store = RunStore()
        self.gateway = AgentGateway(store=self.store, workspace_root=self.root / "install")

    def _preview(self, agent, *args, success=True):
        completed = subprocess.run(
            [str(self.launcher), "launch", agent, "--preview", "--json", *args],
            cwd=self.project, text=True, capture_output=True, timeout=20, check=False,
        )
        self.assertEqual(completed.returncode, 0 if success else 1, completed.stdout + completed.stderr)
        self.assertNotIn("private fixture value", completed.stdout + completed.stderr)
        self.assertNotIn("local-fixture", completed.stdout + completed.stderr)
        return json.loads(completed.stdout)

    def test_linked_launcher_resolves_paths_in_the_callers_directory(self):
        for agent, args, expected in [
            ("codex", [], self.project),
            ("codex", ["--workspace", "."], self.project),
            ("claude", ["--workspace=src"], self.project / "src"),
            ("hermes", ["--workspace", "src"], self.project / "src"),
            ("codex", ["--workspace", str(self.project)], self.project),
        ]:
            with self.subTest(agent=agent, arguments=args):
                result = self._preview(agent, *args)
                self.assertEqual(result["workspace"], str(expected))
                self.assertEqual(result["files"], 3 if expected == self.project else 1)
                self.assertEqual(result["envFiles"], 1 if expected == self.project else 0)
                self.assertEqual(result["network"], "open")
        self.assertEqual(self.store.list_agent_sessions(), [])
        self.assertEqual(self.store.list_agent_manifests(), [])
        self.assertFalse((self.root / "state/sessions").exists())
        self.assertFalse((self.root / "ran-agent").exists())

    def test_preview_reuses_launch_workspace_checks(self):
        (self.project / "outside").symlink_to(self.root / "unrelated")
        error = self._preview("codex", "--workspace", ".", success=False)
        self.assertIn("outside", error["typedError"])
        self.assertFalse((self.root / "ran-agent").exists())

    def test_invalid_cli_arguments_are_refused_before_launch(self):
        for args in (["--allow-host", "https://example.org"], ["--allow-host", "api.example", "--allow-unsandboxed"]):
            self.assertIn("--allow-host", self._preview("codex", *args, success=False)["typedError"])
        self.assertEqual(self.store.list_agent_sessions(), [])

    def test_explicit_settings_never_silently_revert_to_advisory_or_open(self):
        with patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=False):
            for invalid in [[], [""], ["*.example.com"], ["example.com:80"], ["127.0.0.1"], ["x" * 64], ["a..b"], ["a.test,b.test"]]:
                with self.subTest(invalid=invalid), self.assertRaisesRegex(AgentGatewayError, "hostname"):
                    launch_hosts(invalid, False)
            request = InteractiveAgentStartRequest(workspace=str(self.project), allowedHosts=["api.example.com"])
            for start in (self.gateway.start_interactive_session, self.gateway.run_attached_interactive_session):
                with self.assertRaisesRegex(AgentGatewayError, "requires the macOS sandbox"):
                    start("codex", request)
        self.assertEqual(self.store.list_agent_sessions(), [])
        self.assertFalse((self.root / "ran-agent").exists())

    def test_policy_only_banner_is_explicit_about_advisory_proxy(self):
        session = SimpleNamespace(containment=SimpleNamespace(osSandbox="none", network="proxy-allowlist-advisory"))
        banner = _attached_containment_banner(SimpleNamespace(session=session, egress=object()))
        self.assertIn("advisory", banner)
        self.assertIn("connect directly", banner)

    def test_per_launch_hosts_only_narrow_the_environment(self):
        with patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=True), patch("runtime.agent_sandbox.sandbox_exec_path", return_value="/test"):
            os.environ["CNA_EGRESS_ALLOW"] = "*.example.org, login.example.net"
            self.assertEqual(launch_hosts(["API.example.org.", "api.example.org", "login.example.net"], False), ("api.example.org", "login.example.net"))
            with self.assertRaisesRegex(AgentGatewayError, "subset"):
                launch_hosts(["unexpected.example.net"], False)
            self.assertEqual(launch_hosts(None, False), ("*.example.org", "login.example.net"))

    def test_enforced_launch_records_effective_hosts_and_source_project(self):
        binary, _ = install_stand_in_sandbox_exec(self.root)
        self.enterContext(patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=True))
        self.enterContext(patch("runtime.agent_sandbox.sandbox_exec_path", return_value=str(binary)))
        self.enterContext(patch("runtime.agent_sandbox.unix_socket_allow_rule", return_value="; test broker rule"))
        self.enterContext(patch("runtime.agent_sandbox.loopback_port_allow_rule", return_value="; test proxy rule"))
        self.enterContext(patch("runtime.agents.sessions.SessionBroker.start", autospec=True, side_effect=lambda broker: broker))
        self.enterContext(patch("runtime.agents.sessions.EgressProxy.start", autospec=True, side_effect=lambda proxy: proxy))
        agent = self.gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", executable=sys.executable, arguments=["-c", "pass"]))
        request = InteractiveAgentStartRequest(workspace=str(self.project), allowedHosts=["API.example.org."])
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            session = self.gateway.run_attached_interactive_session(agent.agentId, request)
        self.assertIn("api.example.org", output.getvalue())
        self.assertEqual(session.exitCode, 0)
        self.assertFalse(session.containmentReport.networkAllowed)
        events = self.store.list_path_events(session.pathKey)
        profile = next(event.data for event in events if event.action == "interactive:sandbox:profile")
        self.assertEqual(profile["allowedHosts"], ["api.example.org"])
        self.assertIn(f'(deny file-write* (subpath "{self.project}"))', Path(profile["profilePath"]).read_text(encoding="utf-8"))
        self.assertNotIn("CNA_EGRESS_ALLOW", os.environ)
        self.assertEqual(self.gateway._egress, {})
