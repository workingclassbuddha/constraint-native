from __future__ import annotations

import subprocess
from pathlib import Path

from .path_safety import safe_copy_tree
from .schemas import WorkspaceRef


IGNORED_COPY_DIRS = {".git", ".cna", ".cna-artifacts", ".venv", "__pycache__", ".pytest_cache", "node_modules", "dist"}


class WorkspaceError(RuntimeError):
    pass


class WorkspaceManager:
    def prepare(self, source_cwd: str | Path, run_id: str, isolated: bool = True) -> tuple[WorkspaceRef, Path]:
        source = Path(source_cwd).resolve()
        if not source.exists() or not source.is_dir():
            raise WorkspaceError(f"workspace cwd does not exist: {source}")

        git_root = self._git_root(source)
        if not isolated:
            base_commit = self._git(["rev-parse", "HEAD"], cwd=git_root or source, check=False) or "no-git"
            branch = self._git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=git_root or source, check=False) or "current"
            return (
                WorkspaceRef(
                    sourceCwd=str(source),
                    worktreePath=str(source),
                    branch=branch,
                    baseCommit=base_commit,
                    dirtyStateNote=self._dirty_note(git_root or source),
                    isolated=False,
                ),
                source,
            )

        if git_root is not None:
            return self._prepare_git_worktree(source=source, git_root=git_root, run_id=run_id)
        return self._prepare_copy_workspace(source=source, run_id=run_id)

    def _prepare_git_worktree(self, source: Path, git_root: Path, run_id: str) -> tuple[WorkspaceRef, Path]:
        base_commit = self._git(["rev-parse", "HEAD"], cwd=git_root)
        branch = f"codex/cna-run-{run_id}"
        worktree_root = git_root / ".cna" / "worktrees" / run_id
        worktree_root.parent.mkdir(parents=True, exist_ok=True)

        if not worktree_root.exists():
            result = subprocess.run(
                ["git", "worktree", "add", "-b", branch, str(worktree_root), base_commit],
                cwd=git_root,
                text=True,
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                raise WorkspaceError((result.stderr or result.stdout or "git worktree add failed").strip())

        relative_cwd = source.relative_to(git_root)
        worktree_cwd = (worktree_root / relative_cwd).resolve()
        dirty_note = self._dirty_note(git_root)
        if not worktree_cwd.exists():
            worktree_cwd.parent.mkdir(parents=True, exist_ok=True)
            safe_copy_tree(source, worktree_cwd, ignored_dirs=IGNORED_COPY_DIRS)
            copied_note = "source cwd was absent at the base commit; copied current source subtree into the isolated worktree"
            dirty_note = f"{dirty_note}; {copied_note}" if dirty_note else copied_note
        return (
            WorkspaceRef(
                sourceCwd=str(source),
                worktreePath=str(worktree_root.resolve()),
                branch=branch,
                baseCommit=base_commit,
                dirtyStateNote=dirty_note,
                isolated=True,
            ),
            worktree_cwd,
        )

    def _prepare_copy_workspace(self, source: Path, run_id: str) -> tuple[WorkspaceRef, Path]:
        worktree_root = source / ".cna" / "worktrees" / run_id
        worktree_root.parent.mkdir(parents=True, exist_ok=True)
        if not worktree_root.exists():
            try:
                safe_copy_tree(source, worktree_root, ignored_dirs=IGNORED_COPY_DIRS)
            except ValueError as exc:
                raise WorkspaceError(str(exc)) from exc
        return (
            WorkspaceRef(
                sourceCwd=str(source),
                worktreePath=str(worktree_root.resolve()),
                branch=f"copy/cna-run-{run_id}",
                baseCommit="no-git",
                dirtyStateNote="source cwd is not a git checkout; runtime used an isolated filesystem copy",
                isolated=True,
            ),
            worktree_root.resolve(),
        )

    def _git_root(self, cwd: Path) -> Path | None:
        output = self._git(["rev-parse", "--show-toplevel"], cwd=cwd, check=False)
        return Path(output).resolve() if output else None

    def _dirty_note(self, cwd: Path) -> str | None:
        status = self._git(["status", "--porcelain"], cwd=cwd, check=False)
        if not status:
            return None
        lines = [line for line in status.splitlines() if line.strip()]
        return f"source checkout had {len(lines)} dirty/untracked path(s); isolated run starts from HEAD {self._git(['rev-parse', '--short', 'HEAD'], cwd=cwd, check=False) or ''}".strip()

    def _git(self, args: list[str], cwd: Path, check: bool = True) -> str:
        result = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True, check=False)
        if result.returncode != 0:
            if check:
                raise WorkspaceError((result.stderr or result.stdout or "git command failed").strip())
            return ""
        return result.stdout.strip()
