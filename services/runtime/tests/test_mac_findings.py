"""Fixes from the first macOS verification run (2026-11-26).

- Hermes v0.22.5 --help: --yolo "Bypass all dangerous command approval prompts"; our managed config declares no
  hooks, so --accept-hooks is unnecessary. Neither flag should be passed.
- Claude Code 2.1.332 --help: under --bare, "Anthropic auth is strictly ANTHROPIC_API_KEY or apiKeyHelper";
  the scrubbed env dropped it, so protected Claude sessions couldn't authenticate.
- Keychain: items created with the security CLI are readable without a prompt by anything that runs
  /usr/bin/security, so the agent sandbox must not let the agent exec it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from runtime.agent_sandbox import AgentSandboxSpec, build_agent_profile
from runtime.agents import AgentGateway
from runtime.containment import adapter_containment
from runtime.schemas import AgentContainmentPolicy, AgentRegisterRequest, AgentRunProfile
from runtime.storage import RunStore


@pytest.fixture()
def gateway(tmp_path: Path, monkeypatch) -> AgentGateway:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    (tmp_path / "repo").mkdir()
    return AgentGateway(store=RunStore(tmp_path / "db" / "runtime.sqlite3"), workspace_root=tmp_path / "repo")


def _command(gateway: AgentGateway, kind: str, tmp_path: Path):
    agent = gateway.register_agent(AgentRegisterRequest(kind=kind, executable=sys.executable))
    manifest = gateway._manifest_for_agent(agent.agentId)
    profile = AgentRunProfile(workspace=str(tmp_path / "repo"), policy=AgentContainmentPolicy())
    return gateway._interactive_command_and_env(manifest, profile, tmp_path / "repo", tmp_path / "home", tmp_path / "home" / "cfg", "agent_x", "g", {})


def test_hermes_is_not_launched_with_yolo_or_accept_hooks(gateway: AgentGateway, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_ENABLE_LIVE_HERMES", "1")
    command, _env = _command(gateway, "hermes", tmp_path)

    assert "--yolo" not in command
    assert "--accept-hooks" not in command


def test_hermes_containment_cites_the_verified_help_text():
    basis = " ".join(adapter_containment("hermes-cli").basis)

    assert "v0.22.5" in basis
    assert "--yolo" in basis


def test_claude_gets_its_api_key_and_nothing_else_secret(gateway: AgentGateway, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_ENABLE_LIVE_CLAUDE", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-should-not-leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-should-not-leak")

    _command_line, env = _command(gateway, "claude-code", tmp_path)

    assert env.get("ANTHROPIC_API_KEY") == "sk-ant-test-key"
    assert "OPENAI_API_KEY" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_other_agents_do_not_receive_the_anthropic_key(gateway: AgentGateway, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_ENABLE_LIVE_HERMES", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")

    _command_line, env = _command(gateway, "hermes", tmp_path)

    assert "ANTHROPIC_API_KEY" not in env


def test_agent_profile_forbids_running_the_security_cli(tmp_path: Path):
    spec = AgentSandboxSpec(capsule=tmp_path / "c", managed_home=None, home=tmp_path / "home", state_dir=tmp_path / "state", repo_root=tmp_path / "repo")

    assert '(deny process-exec (literal "/usr/bin/security"))' in build_agent_profile(spec)
