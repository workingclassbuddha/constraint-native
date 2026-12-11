import subprocess
from pathlib import Path

import pytest

from runtime.agent import AgentRuntime
from runtime.constraints import ConstraintEngine
from runtime.schemas import AgentBudget, AgentRun, RunEvent, RunEventType, RunRequest, RunResponse
from runtime.storage import RunStore
from runtime.tools import inspect_unified_diff
from runtime.workspace import WorkspaceError, WorkspaceManager


def test_sqlite_store_persists_run_and_ordered_events(tmp_path: Path):
    store = RunStore(tmp_path / "runtime.sqlite3")
    constraints = ConstraintEngine().initial_snapshot()
    response = RunResponse(
        run=AgentRun(task="Inspect.", cwd=str(tmp_path), budget=AgentBudget(), objective="Inspect."),
        trace=[],
        constraints=constraints,
    )
    store.save_response(response)
    store.append_event(RunEvent(runId=response.run.runId, sequence=0, type=RunEventType.RUN_STARTED, message="started"))
    store.append_event(RunEvent(runId=response.run.runId, sequence=0, type=RunEventType.COMPLETED, message="done"))

    loaded = store.load_response(response.run.runId)
    events = store.list_events(response.run.runId)

    assert loaded is not None
    assert loaded.run.runId == response.run.runId
    assert [event.sequence for event in events] == [1, 2]


def test_workspace_manager_creates_git_worktree_branch(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    workspace, cwd = WorkspaceManager().prepare(repo, "run_test", isolated=True)

    assert workspace.branch == "codex/cna-run-run_test"
    assert workspace.isolated is True
    assert cwd == Path(workspace.worktreePath)
    assert (cwd / "README.md").exists()


def test_workspace_manager_rejects_symlinks_in_copy_workspace(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("hello\n", encoding="utf-8")
    (source / "escape").symlink_to(tmp_path / "outside.txt")

    with pytest.raises(WorkspaceError, match="workspace_symlink_rejected"):
        WorkspaceManager().prepare(source, "run_symlink", isolated=True)


def test_safe_copy_tree_rejects_symlink_created_during_copy(tmp_path: Path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("hello\n", encoding="utf-8")
    destination = tmp_path / "destination"
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    from runtime import path_safety
    original_copy_regular_file = path_safety._copy_regular_file

    def copy_regular_file_with_late_symlink(src, dst, root, label, **kwargs):
        original_copy_regular_file(src, dst, root, label, **kwargs)
        late = source / "late_escape"
        if not late.exists():
            late.symlink_to(outside)

    monkeypatch.setattr(path_safety, "_copy_regular_file", copy_regular_file_with_late_symlink)
    with pytest.raises(ValueError, match="workspace_symlink_rejected"):
        path_safety.safe_copy_tree(source, destination, ignored_dirs=set())
    assert not (destination / "late_escape").exists()


def test_safe_copy_tree_ignores_build_artifact_symlinks(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("hello\n", encoding="utf-8")
    build_dir = source / ".build"
    build_dir.mkdir()
    (build_dir / "debug").symlink_to(tmp_path / "outside.txt")
    destination = tmp_path / "destination"

    from runtime import path_safety
    path_safety.safe_copy_tree(source, destination)

    assert (destination / "README.md").exists()
    assert not (destination / ".build").exists()


def test_patch_validation_blocks_path_escape_and_secret(tmp_path: Path):
    escape = "--- a/../outside.txt\n+++ b/../outside.txt\n@@ -0,0 +1 @@\n+oops\n"
    secret = "--- a/app.py\n+++ b/app.py\n@@ -0,0 +1 @@\n+OPENAI_API_KEY=sk-1234567890abcdef1234567890\n"

    assert inspect_unified_diff(tmp_path, escape).validationStatus == "blocked"
    assert inspect_unified_diff(tmp_path, secret).validationStatus == "blocked"


def test_tool_applies_unified_diff_inside_workspace_copy(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "tests").mkdir()
    (source / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (source / "tests" / "test_app.py").write_text("from app import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8")
    runtime = AgentRuntime(store=RunStore(tmp_path / "runtime.sqlite3"))
    response = runtime.run(
        RunRequest(task="Fix the calculator bug.", cwd=str(source), budget=AgentBudget(maxSteps=12, remainingSteps=12))
    )

    assert response.run.status == "COMPLETED"
    assert "return a + b" in (Path(response.run.cwd) / "app.py").read_text(encoding="utf-8")
    assert "return a - b" in (source / "app.py").read_text(encoding="utf-8")
