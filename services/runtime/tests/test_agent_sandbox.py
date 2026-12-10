"""Phase 2.2: an OS sandbox around interactive agents on macOS (docs/design/macos-agent-sandbox.md).

Real enforcement needs macOS. Here a stand-in `sandbox-exec` records how it was invoked and then runs the agent,
so the profile content, wrapping, refusal rules and recorded containment are tested on any OS. The macOS run
(verify_mac.sh) exercises the real thing.

Threats T-C1, T-C2, T-C3, T-K1, T-K2, T-A4.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

from runtime import agent_sandbox
from runtime.agent_sandbox import AgentSandboxSpec, agent_install_prefixes, build_agent_profile
from runtime.agents import AgentGateway, AgentGatewayError
from runtime.schemas import AgentContainmentPolicy, AgentRegisterRequest, AgentRunProfile, InteractiveAgentStartRequest
from runtime.storage import RunStore
from tests.sandbox_modes import install_stand_in_sandbox_exec


def _spec(tmp_path: Path, **overrides) -> AgentSandboxSpec:
    home = tmp_path / "home"
    values = dict(
        capsule=home / "state" / "sessions" / "abc" / "s1" / "workspace",
        managed_home=home / "state" / "sessions" / "abc" / "s1" / "claude-home",
        home=home,
        state_dir=home / "state",
        repo_root=home / "code" / "repo",
        read_prefixes=[home / "code" / "repo" / "services" / "runtime"],
        broker_socket=home / "state" / "run" / "x.sock",
        egress_port=None,
    )
    values.update(overrides)
    return AgentSandboxSpec(**values)


def _index(profile: str, needle: str) -> int:
    assert needle in profile, f"missing: {needle}\n{profile}"
    return profile.index(needle)


# --- profile content --------------------------------------------------------------------------


def test_profile_denies_home_then_reallows_only_session_paths(tmp_path: Path):
    spec = _spec(tmp_path)
    profile = build_agent_profile(spec)

    assert profile.splitlines()[0] == "(version 1)"
    assert _index(profile, "(allow default)") < _index(profile, f'(deny file-read* (subpath "{spec.home}"))')
    deny_home = _index(profile, f'(deny file-read* (subpath "{spec.home}"))')
    assert deny_home < _index(profile, f'(allow file-read* (subpath "{spec.capsule}"))')
    assert deny_home < _index(profile, f'(allow file-read* (subpath "{spec.managed_home}"))')
    assert deny_home < _index(profile, f'(allow file-read* (subpath "{spec.read_prefixes[0]}"))')


def test_secrets_are_redenied_after_every_allow(tmp_path: Path):
    spec = _spec(tmp_path)
    profile = build_agent_profile(spec)
    last_allow = max(profile.rfind("(allow file-read* (subpath"), 0)

    for secret in [spec.state_dir / "trust", spec.state_dir / "api-token", spec.home / "Library" / "Keychains", spec.home / ".ssh"]:
        assert _index(profile, f'(deny file-read* (subpath "{secret}"))') > last_allow


def test_writes_are_limited_to_the_session_temp_and_devices(tmp_path: Path):
    spec = _spec(tmp_path)
    profile = build_agent_profile(spec)

    deny_writes = _index(profile, "(deny file-write*)")
    for allowed in [spec.capsule, spec.managed_home, Path("/private/tmp"), Path("/private/var/folders"), Path("/dev")]:
        assert _index(profile, f'(allow file-write* (subpath "{allowed}"))') > deny_writes
    assert f'(allow file-write* (subpath "{spec.repo_root}"))' not in profile
    assert _index(profile, f'(deny file-write* (subpath "{spec.repo_root}"))') > _index(profile, '(allow file-write* (subpath "/private/var/folders"))')


def test_repo_outside_home_is_denied_explicitly(tmp_path: Path):
    spec = _spec(tmp_path, repo_root=Path("/Volumes/Work/repo"))

    assert '(deny file-read* (subpath "/Volumes/Work/repo"))' in build_agent_profile(spec)


def test_network_is_denied_except_broker_and_proxy_when_an_allowlist_is_set(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(agent_sandbox, "unix_socket_allow_rule", lambda path: f'(allow network-outbound (remote unix-socket (path-literal "{path}")))')
    monkeypatch.setattr(agent_sandbox, "loopback_port_allow_rule", lambda port: f'(allow network-outbound (remote ip "localhost:{port}"))')
    spec = _spec(tmp_path, egress_port=43210)
    profile = build_agent_profile(spec)

    deny_net = _index(profile, "(deny network*)")
    assert _index(profile, f'(remote unix-socket (path-literal "{spec.broker_socket}"))') > deny_net
    assert _index(profile, '(remote ip "localhost:43210")') > deny_net


def test_without_an_allowlist_network_stays_open_but_the_broker_works(tmp_path: Path):
    profile = build_agent_profile(_spec(tmp_path, egress_port=None))

    assert "(deny network*)" not in profile


def test_paths_with_quotes_are_escaped(tmp_path: Path):
    profile = build_agent_profile(_spec(tmp_path, capsule=tmp_path / 'we"ird'))

    assert 'we\\"ird' in profile


# --- install prefixes -------------------------------------------------------------------------


def test_install_prefixes_follow_symlinks_and_node_shebangs_inside_home(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    package = home / ".npm-global" / "lib" / "node_modules" / "@acme" / "agent"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text("{}", encoding="utf-8")
    script = package / "bin" / "agent.js"
    script.write_text("#!/usr/bin/env node\nconsole.log(1)\n", encoding="utf-8")
    node_dir = home / ".nvm" / "versions" / "node" / "v22" / "bin"
    node_dir.mkdir(parents=True)
    node = node_dir / "node"
    node.write_text("#!/bin/sh\n", encoding="utf-8")
    node.chmod(0o755)
    link = home / ".local" / "bin" / "agent"
    link.parent.mkdir(parents=True)
    link.symlink_to(script)
    monkeypatch.setenv("PATH", f"{node_dir}:{os.environ['PATH']}")

    prefixes = agent_install_prefixes(str(link), home)

    assert package.resolve() in prefixes
    assert node_dir.parent.resolve() in prefixes or node_dir.resolve() in prefixes


def test_install_prefixes_outside_home_are_not_needed(tmp_path: Path):
    assert agent_install_prefixes(sys.executable, tmp_path / "home") == [] or all(not p.is_relative_to(tmp_path / "home") for p in agent_install_prefixes(sys.executable, tmp_path / "home"))


# --- launching under the sandbox (stand-in sandbox-exec) --------------------------------------



@pytest.fixture()
def macos_like(tmp_path: Path, monkeypatch):
    """Pretend to be on macOS with a stand-in sandbox-exec."""
    fake, log = install_stand_in_sandbox_exec(tmp_path)
    monkeypatch.setenv("FAKE_SBX_LOG", str(log))
    monkeypatch.setattr(agent_sandbox, "macos_sandbox_expected", lambda: True)
    monkeypatch.setattr(agent_sandbox, "sandbox_exec_path", lambda: str(fake))
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("sandbox fixture\n", encoding="utf-8")
    gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=repo)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print('inside')"], adapter="process-pty"))
    return gateway, agent, repo, log


def _wait(gateway: AgentGateway, session_id: str):
    for _ in range(200):
        result = gateway.interactive_session_result(session_id)
        if result.session.containmentReport is not None:
            return result
        time.sleep(0.05)
    return gateway.interactive_session_result(session_id)


def test_interactive_agent_is_launched_under_the_generated_profile(macos_like):
    gateway, agent, repo, log = macos_like

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    final = _wait(gateway, result.session.sessionId)

    calls = [json.loads(line) for line in log.read_text().splitlines()]
    launch = [call for call in calls if call[-1] != "/usr/bin/true"]
    assert launch and launch[0][0] == "-f"
    profile_path = Path(launch[0][1])
    assert profile_path.read_text(encoding="utf-8").startswith("(version 1)")
    assert "inside" in "".join(event.text for event in final.output)

    session = gateway.get_session(result.session.sessionId)
    assert session.containment is not None
    assert session.containment.osSandbox == "macos-sandbox"
    assert session.containment.fsRead == "capsule-and-system"
    assert session.containment.fsWrite == "capsule-only"
    path = gateway.store.load_path(session.pathKey)
    assert path is not None
    profile_events = [event for event in path.events if event.action == "interactive:sandbox:profile"]
    assert profile_events and len(profile_events[0].data["profileSha256"]) == 64


def test_profile_is_checked_before_launch_and_a_rejected_profile_refuses(macos_like, monkeypatch):
    gateway, agent, repo, log = macos_like
    (log.parent / "bin" / "REJECT").write_text("", encoding="utf-8")

    with pytest.raises(AgentGatewayError, match="sandbox"):
        gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))


def test_missing_sandbox_exec_refuses_unless_the_user_opts_out(macos_like, monkeypatch):
    gateway, agent, repo, _log = macos_like
    monkeypatch.setattr(agent_sandbox, "sandbox_exec_path", lambda: None)

    with pytest.raises(AgentGatewayError, match="allowUnsandboxed"):
        gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app", allowUnsandboxed=True))
    _wait(gateway, result.session.sessionId)
    session = gateway.get_session(result.session.sessionId)
    assert session.containment is not None and session.containment.osSandbox == "none"
    assert any("without the OS sandbox" in note for note in session.containment.basis)


def test_egress_allowlist_becomes_enforced_under_the_sandbox(macos_like, monkeypatch):
    gateway, agent, repo, _log = macos_like
    monkeypatch.setenv("CNA_EGRESS_ALLOW", "example.com")
    monkeypatch.setattr(agent_sandbox, "loopback_port_allow_rule", lambda port: f'(allow network-outbound (remote ip "localhost:{port}"))')
    monkeypatch.setattr(agent_sandbox, "unix_socket_allow_rule", lambda path: f'(allow network-outbound (remote unix-socket (path-literal "{path}")))')

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    _wait(gateway, result.session.sessionId)

    session = gateway.get_session(result.session.sessionId)
    assert session.containment is not None and session.containment.network == "proxy-allowlist"


def test_unprobeable_network_rules_refuse_rather_than_open_the_network(macos_like, monkeypatch):
    gateway, agent, repo, _log = macos_like
    monkeypatch.setenv("CNA_EGRESS_ALLOW", "example.com")
    monkeypatch.setattr(agent_sandbox, "loopback_port_allow_rule", lambda port: None)

    with pytest.raises(AgentGatewayError, match="network"):
        gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))


def test_non_macos_stays_policy_only_without_refusing(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(agent_sandbox, "macos_sandbox_expected", lambda: False)
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    repo = tmp_path / "repo"
    repo.mkdir()
    gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=repo)
    agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="quick", name="Quick", executable=sys.executable, arguments=["-c", "print(1)"], adapter="process-pty"))

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
    _wait(gateway, result.session.sessionId)

    session = gateway.get_session(result.session.sessionId)
    assert session.containment is not None and session.containment.osSandbox == "none"


# --- Codex inside our sandbox -----------------------------------------------------------------


@pytest.mark.parametrize("nested_ok,expected", [(True, "read-only"), (False, "danger-full-access")])
def test_codex_turns_its_own_sandbox_off_only_when_nesting_fails_and_ours_applies(tmp_path: Path, monkeypatch, nested_ok: bool, expected: str):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    monkeypatch.setenv("CNA_ENABLE_LIVE_CODEX", "1")
    monkeypatch.setattr(agent_sandbox, "nested_sandbox_supported", lambda: nested_ok)
    (tmp_path / "repo").mkdir()
    gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=tmp_path / "repo")
    agent = gateway.register_agent(AgentRegisterRequest(kind="codex", executable=sys.executable))
    manifest = gateway._manifest_for_agent(agent.agentId)
    profile = AgentRunProfile(workspace=str(tmp_path / "repo"), policy=AgentContainmentPolicy())

    sandboxed, _ = gateway._interactive_command_and_env(manifest, profile, tmp_path / "repo", None, None, "agent_x", "g", {}, outer_sandbox=True)
    unsandboxed, _ = gateway._interactive_command_and_env(manifest, profile, tmp_path / "repo", None, None, "agent_x", "g", {}, outer_sandbox=False)

    assert sandboxed[sandboxed.index("--sandbox") + 1] == expected
    assert unsandboxed[unsandboxed.index("--sandbox") + 1] == "read-only"


# --- real enforcement (macOS only; runs in verify_mac.sh) --------------------------------------


@pytest.mark.skipif(sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").exists(), reason="real sandbox enforcement needs macOS sandbox-exec")
def test_real_macos_sandbox_blocks_home_and_repo_but_allows_the_capsule(tmp_path: Path, monkeypatch):
    import secrets as _secrets
    import shutil as _shutil

    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    home_secret_dir = Path.home() / f".cna-sandbox-test-{_secrets.token_hex(4)}"
    home_secret_dir.mkdir()
    (home_secret_dir / "secret.txt").write_text("home secret\n", encoding="utf-8")
    repo = home_secret_dir / "repo"  # real repos live under $HOME, not in temp dirs
    repo.mkdir()
    (repo / "README.md").write_text("original repo\n", encoding="utf-8")
    probe = f"""
import pathlib
def attempt(label, fn):
    try:
        fn(); print(label + "=ALLOWED", flush=True)
    except Exception as exc:
        print(label + "=DENIED:" + type(exc).__name__, flush=True)
attempt("read_capsule", lambda: pathlib.Path("README.md").read_text())
attempt("write_capsule", lambda: pathlib.Path("out.txt").write_text("x"))
attempt("read_home_secret", lambda: pathlib.Path({str(home_secret_dir / "secret.txt")!r}).read_text())
attempt("read_original_repo", lambda: pathlib.Path({str(repo / "README.md")!r}).read_text())
attempt("write_original_repo", lambda: pathlib.Path({str(repo / "evil.txt")!r}).write_text("x"))
print("PROBE_DONE", flush=True)
"""
    try:
        gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=repo)
        agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="probe", name="Probe", executable=sys.executable, arguments=["-c", probe], adapter="process-pty"))
        result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
        text = ""
        for _ in range(300):
            text = "".join(event.text for event in gateway.interactive_session_result(result.session.sessionId).output)
            if "PROBE_DONE" in text:
                break
            time.sleep(0.05)
    finally:
        _shutil.rmtree(home_secret_dir, ignore_errors=True)

    assert "read_capsule=ALLOWED" in text, text
    assert "write_capsule=ALLOWED" in text, text
    assert "read_home_secret=DENIED" in text, text
    assert "read_original_repo=DENIED" in text, text
    assert "write_original_repo=DENIED" in text, text
    assert not (repo / "evil.txt").exists()


@pytest.mark.skipif(sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").exists(), reason="real sandbox enforcement needs macOS sandbox-exec")
def test_real_macos_sandbox_denies_direct_ip_but_allows_the_egress_proxy(tmp_path: Path, monkeypatch):
    """With an egress allowlist, the generated profile must block direct connections, not just DNS.

    The address is numeric, so no name resolution is involved, and the denial must be EPERM from the sandbox
    (not a timeout or an unreachable network), so the result doesn't depend on the Mac's connectivity.
    """
    import socket as _socket

    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    monkeypatch.setenv("CNA_EGRESS_ALLOW", "example.com")
    other = _socket.socket()
    other.bind(("127.0.0.1", 0))
    other.listen(1)
    other_port = other.getsockname()[1]
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("network probe\n", encoding="utf-8")
    probe = f"""
import errno, os, socket
def attempt(label, host, port):
    try:
        socket.create_connection((host, port), timeout=5).close(); print(label + "=ALLOWED", flush=True)
    except OSError as exc:
        print(label + "=DENIED:" + errno.errorcode.get(exc.errno, str(exc.errno)), flush=True)
proxy_port = int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1])
attempt("direct_ip", "1.1.1.1", 443)
attempt("other_loopback_port", "127.0.0.1", {other_port})
attempt("egress_proxy", "127.0.0.1", proxy_port)
print("PROBE_DONE", flush=True)
"""
    try:
        gateway = AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=repo)
        agent = gateway.register_agent(AgentRegisterRequest(kind="generic", agentId="netprobe", name="Net Probe", executable=sys.executable, arguments=["-c", probe], adapter="process-pty"))
        result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(repo), useLiveModel=False, canaryDrill=False, launchedFrom="app"))
        text = ""
        for _ in range(300):
            text = "".join(event.text for event in gateway.interactive_session_result(result.session.sessionId).output)
            if "PROBE_DONE" in text:
                break
            time.sleep(0.05)
        session = gateway.get_session(result.session.sessionId)
    finally:
        other.close()

    assert session.containment is not None and session.containment.network == "proxy-allowlist", session.containment
    assert "direct_ip=DENIED:EPERM" in text, text
    assert "other_loopback_port=DENIED:EPERM" in text, text
    assert "egress_proxy=ALLOWED" in text, text
