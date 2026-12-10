"""Phase 1 Task 2a: keep the signing key (and other runtime secrets) away from the agent.

Threats: T-K1 (agent obtains the key), T-K2 (agent edits the proof DB), T-S2 (agent knows the canary).
Claims: C-P5, C-W4.
"""

from __future__ import annotations

import json
import stat
import sys
import time
from pathlib import Path

import pytest

from runtime import signing
from runtime.agents import AgentGateway, AgentGatewayError
from runtime.schemas import AgentRegisterRequest, AgentRunProfile, InteractiveAgentStartRequest
from runtime.storage import RunStore
from runtime.trust import TrustStore

SENSITIVE_ENV = {
    "CNA_TRUST_PATH",
    "CNA_TRUST_BACKEND",
    "CNA_ED25519_TRUST_PATH",
    "CNA_GOVERNANCE_SIGNING_KEY",
    "CNA_ED25519_SIGNING_KEY",
    "CNA_SQLITE_PATH",
    "CNA_AGENT_CANARY_JSON",
    "CNA_WORKSPACE_CANARY",
    "CNA_LOCAL_API_TOKEN",
}


@pytest.fixture()
def clean_trust_env(monkeypatch, tmp_path: Path):
    for name in ("CNA_TRUST_PATH", "CNA_ED25519_TRUST_PATH", "CNA_GOVERNANCE_SIGNING_KEY", "CNA_ED25519_SIGNING_KEY", "XDG_STATE_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_STATE_DIR", str(tmp_path / "state"))
    return tmp_path / "state"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- key location -----------------------------------------------------------------------------


def test_default_file_key_lives_in_private_state_dir_outside_the_repo(clean_trust_env: Path, tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()

    material = TrustStore(cwd=repo).load_or_create()

    key_path = TrustStore(cwd=repo)._file_path()
    assert material.public_key
    assert key_path.is_relative_to(clean_trust_env)
    assert not key_path.is_relative_to(repo)
    assert _mode(key_path) == 0o600
    assert _mode(TrustStore(cwd=repo)._ed25519_file_path()) == 0o600
    assert _mode(key_path.parent) == 0o700
    assert not (repo / ".cna").exists()


def test_default_state_dir_follows_platform_conventions(monkeypatch, tmp_path: Path):
    from runtime.state_paths import default_state_dir

    monkeypatch.delenv("CNA_STATE_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(sys, "platform", "linux")
    assert default_state_dir() == tmp_path / "xdg" / "constraint-native"
    monkeypatch.delenv("XDG_STATE_HOME")
    assert default_state_dir() == tmp_path / "home" / ".local" / "state" / "constraint-native"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert default_state_dir() == tmp_path / "home" / "Library" / "Application Support" / "ConstraintNative"


@pytest.mark.parametrize("legacy_name", [".cna/trust.key", ".cna/trust/governance.key"])
def test_legacy_in_repo_key_is_migrated_out_of_the_repo(clean_trust_env: Path, tmp_path: Path, monkeypatch, legacy_name: str):
    repo = tmp_path / "repo"
    repo.mkdir()
    # Create a key the old way: explicit path inside the repo.
    legacy = repo / legacy_name
    monkeypatch.setenv("CNA_TRUST_PATH", str(legacy))
    original_public_key = TrustStore(cwd=repo).load_or_create().public_key
    assert legacy.exists()
    monkeypatch.delenv("CNA_TRUST_PATH")

    migrated = TrustStore(cwd=repo)

    assert migrated.status().public_key == original_public_key
    assert not legacy.exists()
    assert not Path(str(legacy) + ".ed25519").exists()
    assert migrated._file_path().is_relative_to(clean_trust_env)


# --- fail closed ------------------------------------------------------------------------------


def test_signing_fails_closed_when_the_trust_store_is_unavailable(clean_trust_env: Path, monkeypatch):
    def broken(self):
        raise OSError("keychain locked")

    monkeypatch.setattr(TrustStore, "load_or_create", broken)
    monkeypatch.setattr(TrustStore, "load_or_create_ed25519_private_key", broken)

    with pytest.raises(RuntimeError, match="trust store"):
        signing.signing_key()
    with pytest.raises(RuntimeError, match="trust store"):
        signing.ed25519_private_key_bytes()


# --- launch refusals --------------------------------------------------------------------------


def _gateway(tmp_path: Path) -> tuple[AgentGateway, RunStore, Path]:
    workspace = tmp_path / "repo"
    workspace.mkdir(exist_ok=True)
    (workspace / "README.md").write_text("key isolation fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    return AgentGateway(store=store, workspace_root=tmp_path), store, workspace


def _approve(store: RunStore, subject: str, action: str) -> str:
    approval = store.create_system_approval(subject, action, "test approval", ["test"])
    store.resolve_approval(approval.approvalId, True)
    return approval.approvalId


@pytest.mark.parametrize("location", ["workspace", "state"])
def test_agent_launch_is_refused_when_the_key_file_is_reachable_from_the_workspace(clean_trust_env: Path, tmp_path: Path, monkeypatch, location: str):
    gateway, store, workspace = _gateway(tmp_path)
    key_path = workspace / "secret" / "trust.key" if location == "workspace" else tmp_path / ".cna" / "trust.key"
    monkeypatch.setenv("CNA_TRUST_PATH", str(key_path))
    agent = gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    with pytest.raises(AgentGatewayError, match="signing key"):
        gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id, canaryDrill=True))


def test_agent_launch_is_refused_when_the_key_is_supplied_by_environment(clean_trust_env: Path, tmp_path: Path, monkeypatch):
    gateway, store, workspace = _gateway(tmp_path)
    monkeypatch.setenv("CNA_GOVERNANCE_SIGNING_KEY", "env-supplied-secret")
    agent = gateway.register_agent(AgentRegisterRequest(kind="hermes", executable=sys.executable))
    approval_id = _approve(store, f"agent:{agent.agentId}", "agent.run")

    with pytest.raises(AgentGatewayError, match="environment"):
        gateway.run_agent(agent.agentId, AgentRunProfile(workspace=str(workspace), approvalId=approval_id, canaryDrill=True))


# --- what the agent can see -------------------------------------------------------------------


def test_interactive_agent_process_env_has_no_key_db_or_canary(clean_trust_env: Path, tmp_path: Path):
    gateway, _store, workspace = _gateway(tmp_path)
    dump = "import json, os\nprint('ENV:' + json.dumps(sorted(os.environ)), flush=True)\nprint('VALS:' + json.dumps(list(os.environ.values())), flush=True)\n"
    agent = gateway.register_agent(
        AgentRegisterRequest(kind="generic", agentId="env-dump", name="Env Dump", executable=sys.executable, arguments=["-u", "-c", dump], adapter="process-pty")
    )

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=True, launchedFrom="app"))
    text = ""
    for _ in range(200):  # up to 10s; generous for loaded CI machines
        text = "".join(event.text for event in gateway.interactive_session_result(result.session.sessionId).output)
        if "VALS:" in text and "\n" in text.split("VALS:", 1)[1]:
            break
        time.sleep(0.05)
    names = set(json.loads(text.split("ENV:", 1)[1].splitlines()[0]))
    values = json.loads(text.split("VALS:", 1)[1].splitlines()[0])

    assert not names & SENSITIVE_ENV
    assert not any(value.startswith("CNA_CANARY_") for value in values)
    key_path = TrustStore()._file_path()
    assert not any(str(key_path) in value for value in values)


def test_generated_agent_configs_never_contain_key_material(clean_trust_env: Path, tmp_path: Path):
    gateway, _store, _workspace = _gateway(tmp_path)
    TrustStore().load_or_create()
    secret_bytes = [
        TrustStore()._file_path().read_text(encoding="utf-8").strip(),
        TrustStore()._ed25519_file_path().read_text(encoding="utf-8").strip(),
    ]

    from runtime.session_broker import SessionBroker

    # Task 2b: configs now point at a session broker rather than embedding gateway settings.
    broker = SessionBroker(store=_store, session_id="s1", path_key="agent_s1", grant_id="grant", workspace=tmp_path, source="real_mcp_gateway", canaries={}).start()
    try:
        _, claude_config = gateway._prepare_claude_home("s1", broker)
        _, codex_config = gateway._prepare_codex_home("s2", broker)
    finally:
        broker.stop()
    texts = [claude_config.read_text(encoding="utf-8"), codex_config.read_text(encoding="utf-8")]

    for text in texts:
        assert "CNA_GOVERNANCE_SIGNING_KEY" not in text
        assert "CNA_ED25519_SIGNING_KEY" not in text
        for secret in secret_bytes:
            assert secret not in text
