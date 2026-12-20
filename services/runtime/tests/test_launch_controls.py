"""End-to-end launcher path selection, preview isolation and per-session host requirements."""

from __future__ import annotations

import io
import json
import os
import pty
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, skipUnless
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

    def test_plain_preview_explains_access_and_only_offers_launch_when_found(self):
        for found in (True, False):
            with self.subTest(found=found), patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=False):
                if not found:
                    (self.root / "test-agent").unlink()
                preview = self.gateway.preview_interactive_session(
                    "codex", InteractiveAgentStartRequest(workspace=str(self.project), includeEnvFiles=True),
                )
                text = preview.describe()
                self.assertIn("connect to any host", text)
                self.assertIn("outside the gateway proof", text)
                self.assertIn("may read original files directly", text)
                self.assertIn("will remain in the saved workspace", text)
                self.assertEqual("without --preview" in text, found)
                self.assertEqual("Install the agent" in text, not found)
        self.assertFalse((self.root / "ran-agent").exists())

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
                self.assertEqual(result["files"], 2 if expected == self.project else 1)
                self.assertEqual(result["envFiles"], 1 if expected == self.project else 0)
                self.assertEqual(result["excludedEnvFiles"], result["envFiles"])
                self.assertFalse(result["includeEnvFiles"])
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
        banner = _attached_containment_banner(SimpleNamespace(session=session, egress=object(), include_env_files=False, excluded_env_files=0))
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
        self._stand_in()
        self.enterContext(patch("runtime.agent_sandbox.loopback_port_allow_rule", return_value="; test proxy rule"))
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

    def test_env_opt_in_matches_the_copy_and_expires_after_one_launch(self):
        self.enterContext(patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=False))
        self.enterContext(patch("runtime.agents.sessions.SessionBroker.start", autospec=True, side_effect=lambda broker: broker))
        agent = self.gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="local", executable=sys.executable, arguments=["-c", "pass"]))
        for include in (True, False):
            with self.subTest(include=include):
                flags = ["--include-env-files"] if include else []
                preview = self._preview("codex", "--workspace", ".", *flags)
                self.assertEqual(preview["includeEnvFiles"], include)
                self.assertEqual(preview["files"], 3 if include else 2)
                self.assertEqual(preview["excludedEnvFiles"], 0 if include else 1)
                request = InteractiveAgentStartRequest(workspace=str(self.project), includeEnvFiles=include)
                with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as receipt:
                    session = self.gateway.run_attached_interactive_session(agent.agentId, request)
                self.assertEqual(session.exitCode, 0)
                self.assertEqual((Path(session.capsulePath) / ".env.local").exists(), include)
                self.assertIn("included by request" if include else "may read original files", out.getvalue())
                self.assertIn("Check the saved copy for secrets" if include else "1 omitted from copy", receipt.getvalue())
                launch = next(event.data for event in self.store.list_path_events(session.pathKey) if event.action == "interactive:launch")
                self.assertEqual(launch["includeEnvFiles"], include)
                self.assertEqual(launch["excludedEnvFiles"], preview["excludedEnvFiles"])
                self.assertNotIn(".env.local", str(launch))
                self.assertNotIn("private fixture value", str(launch))
        self.assertTrue((self.project / ".env.local").is_file())

    def test_offline_conflicts_and_missing_sandbox_fail_before_session_creation(self):
        for args in (["--allow-host", "api.example.org"], ["--allow-unsandboxed"]):
            self.assertIn("--offline", self._preview("codex", "--offline", *args, success=False)["typedError"])
        request = InteractiveAgentStartRequest(workspace=str(self.project), offline=True)
        for mac in (True, False):
            with patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=mac), patch("runtime.agent_sandbox.sandbox_exec_path", return_value=None):
                for start in (self.gateway.start_interactive_session, self.gateway.run_attached_interactive_session):
                    with self.assertRaisesRegex(AgentGatewayError, "--offline requires"):
                        start("codex", request)
        self.assertEqual(self.store.list_agent_sessions(), [])
        self.assertFalse((self.root / "state/sessions").exists())

    def _stand_in(self):
        binary, _ = install_stand_in_sandbox_exec(self.root)
        self.enterContext(patch("runtime.agent_sandbox.macos_sandbox_expected", return_value=True))
        self.enterContext(patch("runtime.agent_sandbox.sandbox_exec_path", return_value=str(binary)))
        self.enterContext(patch("runtime.agent_sandbox.unix_socket_allow_rule", return_value="; test broker rule"))
        self.enterContext(patch("runtime.agents.sessions.SessionBroker.start", autospec=True, side_effect=lambda broker: broker))

    def _offline_session(self):
        os.environ["CNA_EGRESS_ALLOW"] = "api.example.org"
        script = """
import os, pathlib, tempfile
tmp = pathlib.Path(os.environ['TMPDIR'])
assert tmp == pathlib.Path.cwd().parent / 'tmp'
assert tmp.stat().st_mode & 0o777 == 0o700
assert str(tmp) == os.environ['TMP'] == os.environ['TEMP'] == tempfile.gettempdir()
assert 'HTTPS_PROXY' not in os.environ and 'HTTP_PROXY' not in os.environ
assert not pathlib.Path('.env.local').exists()
(tmp / 'session-only').write_text('ok')
pathlib.Path('result.txt').write_text('ok')
"""
        agent = self.gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="local", executable=sys.executable, arguments=["-c", script]))
        request = InteractiveAgentStartRequest(workspace=str(self.project), offline=True)
        preview = self.gateway.preview_interactive_session(agent.agentId, request)
        self.assertEqual(preview.network, "offline")
        self.assertEqual(preview.allowedHosts, ())
        self.assertIn("Cloud models", preview.describe())
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as summary:
            session = self.gateway.run_attached_interactive_session(agent.agentId, request)
        self.assertEqual(session.exitCode, 0)
        self.assertIn("Network: offline", out.getvalue())
        self.assertIn("signatures verified", summary.getvalue())
        self.assertIn("Offline (macOS profile)", summary.getvalue())
        self.assertEqual(session.containment.network, "offline")
        self.assertFalse(session.containmentReport.networkAllowed)
        workspace = Path(session.capsulePath)
        self.assertTrue((workspace / "result.txt").is_file())
        self.assertFalse((workspace.parent / "tmp").exists())
        events = self.store.list_path_events(session.pathKey)
        launch = next(event.data for event in events if event.action == "interactive:launch")
        self.assertTrue(launch["offline"])
        self.assertEqual(launch["excludedEnvFiles"], 1)
        profile = next(event.data for event in events if event.action == "interactive:sandbox:profile")
        self.assertTrue(profile["networkDenied"] and profile["privateTemp"])
        self.assertEqual(profile["allowedHosts"], [])
        self.assertEqual(profile["networkMode"], "offline")
        rules = Path(profile["profilePath"]).read_text(encoding="utf-8")
        self.assertIn("(deny network*)", rules)
        self.assertNotIn("localhost:", rules)
        self.assertEqual(os.environ["CNA_EGRESS_ALLOW"], "api.example.org")

    def test_offline_overrides_inherited_hosts_and_cleans_private_tmp(self):
        self._stand_in()
        with patch("runtime.agents.sessions.EgressProxy.start") as proxy, patch("runtime.agent_sandbox.loopback_port_allow_rule") as port_rule:
            self._offline_session()
            proxy.assert_not_called()
            port_rule.assert_not_called()

    @skipUnless(sys.platform == "darwin", "requires macOS sandbox-exec")
    def test_real_macos_sandbox_accepts_offline_profile_and_private_temp(self):
        self._offline_session()

    @skipUnless(sys.platform == "darwin", "requires macOS sandbox-exec")
    def test_offline_readme_example_through_the_linked_cli(self):
        project = self.root / "demo"
        project.mkdir()
        (project / "README.md").touch()
        (project / ".env.local").touch()
        subprocess.run(
            [str(self.launcher), "agents", "register", "generic", "--id", "list-project", "--executable", "/bin/ls", "--arg=-A"],
            cwd=self.project, check=True, capture_output=True, timeout=30,
        )
        flags = ["--workspace", str(project), "--offline"]
        preview = self._preview("list-project", *flags)
        self.assertEqual((preview["files"], preview["excludedEnvFiles"], preview["network"]), (1, 1, "offline"))
        master, slave = pty.openpty()
        try:
            result = subprocess.run(
                [str(self.launcher), "launch", "list-project", *flags, "--no-canary-drill"],
                cwd=self.project, stdin=slave, stdout=slave, stderr=subprocess.PIPE, text=True, timeout=30,
            )
        finally:
            os.close(master)
            os.close(slave)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Completed (exit 0)", result.stderr)
        self.assertIn("Offline (macOS profile)", result.stderr)
        session, = self.store.list_agent_sessions()
        self.assertEqual([entry.name for entry in Path(session.capsulePath).iterdir()], ["README.md"])
        self.assertTrue((project / ".env.local").is_file())

    def test_offline_does_not_pass_provider_credentials_or_probe_hermes(self):
        self._stand_in()
        os.environ.update(CNA_ENABLE_LIVE_HERMES="1", CNA_ENABLE_LIVE_CLAUDE="1")
        (self.root / ".hermes").mkdir()
        (self.root / ".hermes/auth.json").write_text("{}")
        with patch("runtime.agents.gateway._http_health") as health:
            for agent in ("claude", "hermes"):
                request = InteractiveAgentStartRequest(workspace=str(self.project), offline=True, useLiveModel=True)
                _, setup, _, env = self.gateway._prepare_interactive_launch(agent, request, attached=False)
                try:
                    self.assertTrue(setup.broker._gateway.offline)
                    self.assertNotIn("ANTHROPIC_API_KEY", env)
                    self.assertFalse((setup.managed_home / "auth.json").exists())
                finally:
                    self.gateway._stop_interactive_services(setup.session)
            health.assert_not_called()

    def test_missing_offline_broker_rule_refuses_to_start_and_cleans_up(self):
        self._stand_in()
        os.environ["CNA_ENABLE_LIVE_CLAUDE"] = "1"
        request = InteractiveAgentStartRequest(workspace=str(self.project), offline=True)
        with patch("runtime.agent_sandbox.unix_socket_allow_rule", return_value=None), patch.object(self.gateway, "_spawn_interactive_process") as spawn:
            with self.assertRaisesRegex(AgentGatewayError, "broker socket"):
                self.gateway.start_interactive_session("claude", request)
            spawn.assert_not_called()
        self.assertEqual(self.gateway._brokers, {})
        session, = self.store.list_agent_sessions()
        self.assertFalse((Path(session.capsulePath).parent / "tmp").exists())
