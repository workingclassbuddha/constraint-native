"""Profile generation only. These tests never execute a macOS sandbox or an agent."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime import agent_sandbox
from runtime.agent_sandbox import AgentSandboxSpec, SandboxUnavailable, agent_install_prefixes, build_agent_profile


class PrivateTempProfileTests(unittest.TestCase):
    def setUp(self):
        # A test runner can put the whole session and runtime below a shared temp root.
        base = Path("/private/var/folders/aa/test/T")
        session = base / "state" / "sessions" / "opaque"
        install = base / "install"
        self.spec = AgentSandboxSpec(
            home=base / "home",
            state_dir=base / "state",
            repo_root=install,
            source_workspace=base / "source",
            capsule=session / "workspace",
            managed_home=session / "agent",
            private_tmp=session / "tmp",
            read_prefixes=[install / "services" / "runtime", install / ".venv"],
            broker_socket=Path("/private/tmp/cna-short/broker.sock"),
        )

    def test_shared_temp_denied_with_only_session_directories_writable(self):
        profile = build_agent_profile(self.spec)
        for root in ("/private/tmp", "/private/var/tmp", "/private/var/folders"):
            self.assertIn(f'(deny file-read* (subpath "{root}"))', profile)
            self.assertNotIn(f'(allow file-write* (subpath "{root}"))', profile)
        deny_read = profile.index('(deny file-read* (subpath "/private/var/folders"))')
        deny_write = profile.index("(deny file-write*)")
        for directory in (self.spec.capsule, self.spec.managed_home, self.spec.private_tmp):
            self.assertGreater(profile.index(f'(allow file-read* (subpath "{directory}"))'), deny_read)
            self.assertGreater(profile.index(f'(allow file-write* (subpath "{directory}"))'), deny_write)
        for dependency in self.spec.read_prefixes:
            self.assertGreater(profile.index(f'(allow file-read* (subpath "{dependency}"))'), deny_read)
            self.assertNotIn(f'(allow file-write* (subpath "{dependency}"))', profile)

    def test_short_broker_path_keeps_only_the_exact_socket(self):
        self.spec.egress_port = 9123
        socket_rule = '(allow network-outbound (literal "/private/tmp/cna-short/broker.sock"))'
        with patch.object(agent_sandbox, "unix_socket_allow_rule", return_value=socket_rule), patch.object(
            agent_sandbox, "loopback_port_allow_rule", return_value='(allow network-outbound (remote ip "localhost:9123"))'
        ):
            profile = build_agent_profile(self.spec)
        self.assertIn(f'(allow file-read* (literal "{self.spec.broker_socket}"))', profile)
        self.assertNotIn('(allow file-read* (subpath "/private/tmp/cna-short"))', profile)
        self.assertGreater(profile.index(socket_rule), profile.index("(deny network*)"))

    def test_private_tmp_cannot_be_shared_or_an_existing_session_directory(self):
        for invalid in (Path("/private/tmp"), self.spec.state_dir, self.spec.capsule, self.spec.managed_home):
            with self.subTest(path=invalid), self.assertRaises(SandboxUnavailable):
                self.spec.private_tmp = invalid
                build_agent_profile(self.spec)

    def test_temp_executable_and_interpreter_do_not_require_their_shared_parent(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            tool = root / "tool"
            interpreter = root / "interpreter"
            tool.write_text(f"#!{interpreter}\n", encoding="utf-8")
            interpreter.touch()
            with patch.object(agent_sandbox, "SHARED_TEMP_DIRS", (root,)), patch.dict("os.environ", {"CNA_SANDBOX_EXTRA_READ": ""}):
                self.assertEqual(agent_install_prefixes(str(tool), root / "home"), [tool, interpreter])
