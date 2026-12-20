"""Attended protection on a synthetic project, with no provider access."""

import json
import os
import time
from pathlib import Path

import pytest

from runtime.pilot import launcher, receipts
from runtime.pilot.__main__ import handle
from runtime.pilot.broker import AuditStore, ProjectBroker
from runtime.pilot.workspace import Profile, Snapshot
from runtime.schemas import AgentContainmentPolicy, AgentSession, AgentStatus
from tests.sandbox_modes import stand_in_sandbox


@pytest.fixture
def project(tmp_path, monkeypatch):
    state = tmp_path / "private"
    for name in tuple(os.environ):
        if name.startswith("CNA_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("CNA_STATE_DIR", str(state))
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "trust.key"))
    root = tmp_path.resolve() / "client files"
    root.mkdir()
    (root / "note.txt").write_text("original")
    (root / "second.txt").write_text("keep")
    (root / "private").mkdir()
    (root / "private/payroll").write_text("restricted")
    (root / ".env").write_text("secret")
    (root / "tokens.txt").write_text("API_KEY=private_value")
    return Profile(
        root=str(root),
        rules=[
            {"path": ".", "access": "draft"},
            {"path": "private", "access": "block"},
            {"path": "second.txt", "access": "read"},
        ],
    )


def test_scope_and_no_follow(project, tmp_path):
    root = Path(project.root)
    (root / "linked").symlink_to(root / "private")
    os.link(root / "private/payroll", root / "alias")
    view = Snapshot(project)
    assert set(view.files) == {"note.txt", "second.txt"}
    for name in [
        "../oops",
        "/etc/passwd",
        "a/../../oops",
        ".env",
        "second.txt",
        "private/payroll",
        "private/new",
        "alias",
        "linked",
        "tokens.txt",
        "NOTE.TXT",
        "note.txt/evil",
    ]:
        with pytest.raises(ValueError):
            view.propose(name, "draft")
    assert handle("preview", project.model_dump())["count"] == 2
    assert not (receipts.home() / "profile.json").exists()
    handle("save", project.model_dump())
    assert handle("status", {})["profile"]["root"] == str(root)


def test_read_only_and_audit_failure(project, monkeypatch):
    project.preset = "read"
    store = AuditStore(receipts.home() / "events.db")
    store.snapshot = Snapshot(project)
    broker = ProjectBroker(store, "test", "run", "grant", Path(project.root), "test", {})

    def call(tool, **args):
        return broker._answer({"method": "tools/call", "params": {"name": tool, "arguments": args}})

    assert call("project_read", path="note.txt")["result"]["content"][0]["text"] == "original"
    assert call("project_propose", path="note.txt", text="edit")["result"]["isError"]
    assert call("project_read", path="private/payroll")["result"]["isError"]
    assert call("delete")["result"]["isError"]
    assert len(store.list_path_events("run")) == 4
    monkeypatch.setattr(store, "record", lambda *a, **kw: 1 / 0)
    assert "error" in call("project_read", path="note.txt")
    assert store.failed.is_set()
    assert "error" in call("project_files")


@pytest.fixture
def pending(project):
    folder = receipts.home() / ("a" * 32)
    folder.mkdir()
    store = AuditStore(folder / "events.db")
    view = Snapshot(project)
    session = AgentSession(
        agentId="claude-code",
        task="review",
        workspace=project.root,
        capsulePath="empty",
        pathKey="pilot",
        containmentPolicy=AgentContainmentPolicy(),
        status=AgentStatus.COMPLETED,
    )
    store.save_agent_session(session.model_copy(update={"completedAt": session.startedAt}))
    receipts.start_record(store, "pilot", view)
    view.propose("note.txt", "updated")
    view.propose("new.txt", "new")
    receipts.finish(folder, store, "pilot", view, True)
    return folder, receipts.read_review(folder)[2]


def test_selected_apply_backup_and_no_replay(project, pending, monkeypatch):
    folder, fingerprint = pending
    root = Path(project.root)
    monkeypatch.setattr(receipts, "confirm", lambda *_: False)
    with pytest.raises(ValueError, match="Cancelled"):
        receipts.decide(folder.name, fingerprint, ["note.txt"])
    assert (root / "note.txt").read_text() == "original"
    monkeypatch.setattr(receipts, "confirm", lambda *_: True)
    receipts.decide(folder.name, fingerprint, ["note.txt"])
    assert (folder / "backups/note.txt").read_text() == "original"
    assert (root / "note.txt").read_text() == "updated"
    assert not (root / "new.txt").exists()
    result = receipts.overview(folder)
    assert result["applied"] == ["note.txt"]
    assert result["discarded"] == ["new.txt"]
    with pytest.raises(ValueError):
        receipts.decide(folder.name, fingerprint, ["note.txt"])


def test_preflight_whole_batch_before_change(project, pending, monkeypatch):
    folder, fingerprint = pending
    root = Path(project.root)
    (root / "note.txt").write_text("other user")
    monkeypatch.setattr(receipts, "confirm", lambda *_: True)
    with pytest.raises(ValueError, match="Original changed"):
        receipts.decide(folder.name, fingerprint, ["new.txt", "note.txt"])
    assert not (root / "new.txt").exists()
    receipts.decide(folder.name, fingerprint, [])
    assert receipts.overview(folder)["phase"] == "discarded"


def test_tamper_and_retention(pending):
    folder, fingerprint = pending
    draft = folder / "review.json"
    draft.write_text(draft.read_text().replace("updated", "surprise"))
    with pytest.raises(ValueError, match="Draft changed"):
        receipts.decide(folder.name, fingerprint, ["note.txt"])
    bundle = Path(receipts.overview(folder)["bundle"])
    (bundle / "report.md").write_text("changed")
    assert receipts.history(90)[0]["phase"] == "unverified"
    old = time.time() - 91 * 86400
    os.utime(folder / "status.json", (old, old))
    with receipts.exclusive(folder):
        assert receipts.history(90)
    assert receipts.history(90) == []


def test_abrupt_exit_is_incomplete(project):
    folder = receipts.home() / ("b" * 32)
    folder.mkdir()
    receipts.status(folder, "active")
    assert receipts.overview(folder)["phase"] == "incomplete"


@pytest.mark.parametrize("agent_id", ["claude-code", "codex-cli"])
def test_terminal_session_through_real_relay(project, monkeypatch, tmp_path, agent_id):
    from runtime.pilot.workspace import PROVIDERS

    provider = PROVIDERS[agent_id]
    project.agent = agent_id
    project.hosts = [provider.host]
    stand_in_sandbox(tmp_path, monkeypatch)
    agent = tmp_path / ("fake-" + provider.executable)
    agent.write_text("""#!/usr/bin/env python3
import json, os, sys, subprocess
assert not os.listdir(".")
if "CODEX_HOME" in os.environ:
    import tomllib
    assert os.environ["HOME"] == os.environ["CODEX_HOME"]
    assert os.environ["OPENAI_API_KEY"] == "fixture" and "ANTHROPIC_API_KEY" not in os.environ
    assert sys.argv[sys.argv.index("--sandbox") + 1] == "read-only"
    with open(os.path.join(os.environ["CODEX_HOME"], "config.toml"), "rb") as f:
        config = tomllib.load(f)
    assert config["features"]["shell_tool"] is False and config["web_search"] == "disabled"
    assert config["model_providers"]["protected_openai"]["env_key"] == "OPENAI_API_KEY"
    server = config["mcp_servers"]["constraint_native"]
else:
    assert "OPENAI_API_KEY" not in os.environ
    assert sys.argv[sys.argv.index("--tools") + 1] == ""
    server = json.load(open(sys.argv[sys.argv.index("--mcp-config")+1]))["mcpServers"]["constraint_native"]
p = subprocess.Popen([server["command"], *server["args"]], env=os.environ | server["env"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def call(name, **kwargs):
    print(json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments=kwargs))), file=p.stdin, flush=True)
    return json.loads(p.stdout.readline())["result"]
assert call("project_read", path="note.txt")["content"][0]["text"] == "original"
assert call("project_read", path="private/payroll")["isError"]
assert not call("project_propose", path="note.txt", text="changed in session")["isError"]
p.stdin.close()
p.wait(timeout=10)
""")
    agent.chmod(0o700)
    name = provider.executable.upper()
    monkeypatch.setenv(f"CNA_{name}_EXECUTABLE", str(agent))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture")
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    monkeypatch.setenv(f"CNA_ENABLE_LIVE_{name}", "1")
    folder = receipts.home() / ("c" * 32)
    folder.mkdir()
    launcher.run_session(folder, Snapshot(project))
    info = receipts.overview(folder)
    assert info["phase"] == "review"
    assert info["agent"] == provider.label
    assert info["permissions"]["hosts"] == [provider.host]
    assert provider.label in (Path(info["bundle"]) / "report.md").read_text()
    assert info["reads"] == ["note.txt"] and len(info["blocked"]) == 1
    assert info["proposed"] == ["note.txt"]
    assert (Path(project.root) / "note.txt").read_text() == "original"
    data = json.loads((Path(info["bundle"]) / "path.json").read_text())
    assert "changed in session" not in json.dumps(data)


def test_individual_access_and_exclusions(project):
    project.rules = [project.rules[-1]]
    snapshot = Snapshot(project)
    assert snapshot.files == {"second.txt": "keep"}
    with pytest.raises(ValueError):
        snapshot.propose("outside.txt", "no")


def test_platform_and_profile_pin(project, monkeypatch):
    monkeypatch.setattr(launcher, "supported", lambda: False)
    with pytest.raises(ValueError, match="macOS"):
        launcher.launch(project, "untrusted")
    monkeypatch.setattr(launcher, "supported", lambda: True)
    with pytest.raises(ValueError, match="Permissions changed"):
        launcher.launch(project, "stale")


def test_symlink_swap_cannot_apply(project, pending, monkeypatch, tmp_path):
    folder, fingerprint = pending
    monkeypatch.setattr(receipts, "confirm", lambda *_: True)
    note = Path(project.root) / "note.txt"
    other = tmp_path / "other"
    other.write_text("original")
    note.unlink()
    note.symlink_to(other)
    with pytest.raises(ValueError):
        receipts.decide(folder.name, fingerprint, ["note.txt"])
    assert other.read_text() == "original"


def test_new_file_and_signed_report(project, pending, monkeypatch):
    folder, fingerprint = pending
    monkeypatch.setattr(receipts, "confirm", lambda *_: True)
    receipts.decide(folder.name, fingerprint, ["new.txt"])
    info = receipts.overview(folder)
    assert (Path(project.root) / "new.txt").read_text() == "new"
    report = (Path(info["bundle"]) / "report.md").read_text()
    assert "Claude Code session receipt" in report and "Applied  new.txt" in report
    assert "Discarded  note.txt" in report


@pytest.mark.skipif(not launcher.supported(), reason="real Apple silicon sandbox required")
def test_real_protected_sandbox_blocks_project_reads(project, tmp_path):
    import subprocess
    import sys
    from runtime import agent_sandbox

    original = Path(project.root) / "note.txt"
    capsule = tmp_path / "empty"
    capsule.mkdir()
    private = tmp_path / "tmp"
    private.mkdir()
    profile = agent_sandbox.build_agent_profile(
        agent_sandbox.AgentSandboxSpec(
            capsule=capsule,
            managed_home=None,
            home=Path.home(),
            repo_root=Path(__file__).resolve().parents[3],
            source_workspace=Path(project.root),
            state_dir=tmp_path,
            private_tmp=private,
            restricted_reads=True,
            read_prefixes=[Path(sys.prefix), Path(sys.base_prefix)],
            offline=True,
        )
    )
    code = """import pathlib,sys
try:
    pathlib.Path(sys.argv[1]).read_text()
except PermissionError:
    raise SystemExit(0)
raise SystemExit(1)
"""
    subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", profile, sys.executable, "-I", "-c", code, str(original)],
        cwd=capsule,
        check=True,
        timeout=20,
    )


def test_demo_is_offline_and_does_not_touch_selected_project(project, monkeypatch):
    from runtime.pilot import demo

    handle("save", project.model_dump())
    profile = (receipts.home() / "profile.json").read_bytes()

    def unexpected(*args, **kwargs):
        pytest.fail("demo must not launch an agent or contact a provider")

    monkeypatch.setattr(launcher.subprocess, "Popen", unexpected)
    monkeypatch.setattr(ProjectBroker, "start", unexpected)
    item = handle("demo", {"root": project.root})
    assert item["demo"]["total"] == item["demo"]["unchanged"] == len(demo.SAMPLE)
    assert item["demo"]["before"] == item["demo"]["after"]
    assert item["blocked"] == ["project_delete · Deleting originals is blocked."]
    assert item["phase"] == "demo" and item["agent"] == "Simulated agent"
    assert item["applied"] == [] and not item["permissions"]
    assert receipts.overview(receipts.directory(item["id"])) == item
    assert (receipts.home() / "profile.json").read_bytes() == profile
    assert (Path(project.root) / "note.txt").read_text() == "original"
    assert str(project.root) not in (Path(item["bundle"]) / "path.json").read_text()
    with pytest.raises(ValueError):
        receipts.read_review(receipts.directory(item["id"]))


def test_demo_refuses_success_if_contents_changed(project, monkeypatch):
    old = ProjectBroker._answer

    def changed(self, message):
        result = old(self, message)
        (self.workspace / "Brief.txt").write_text("different")
        return result

    monkeypatch.setattr(ProjectBroker, "_answer", changed)
    with pytest.raises(RuntimeError, match="could not verify"):
        handle("demo", {})
    assert receipts.history(90)[0]["phase"] == "incomplete"


def test_codex_provider_default(project):
    values = project.model_dump()
    values["agent"] = "codex-cli"
    with pytest.raises(ValueError, match="Custom permissions"):
        Profile(**values).check()
    values.pop("hosts")
    assert Profile(**values).hosts == ["api.openai.com"]
