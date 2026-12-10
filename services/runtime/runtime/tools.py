import difflib
import os
import re
import shlex
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from .schemas import ActionKind, ActionProposal, PatchSet, ToolResult, ToolStatus

MAX_OUTPUT = 6000
MAX_SAFE_PATCH_FILES = 5
MAX_SAFE_PATCH_LINES = 240
MAX_DIFF_OUTPUT = 24000
IGNORED_UNTRACKED_PARTS = {"__pycache__", ".pytest_cache", "node_modules", "dist", ".venv"}
DENIED_COMMAND_TOKENS = {";", "&&", "||", "|", ">", ">>", "<", "`", "$(", "rm", "mv", "cp", "curl", "wget", "ssh", "scp"}
ALLOWLISTED_PREFIXES = (
    ("pytest",),
    ("python", "-m", "pytest"),
    ("python3", "-m", "pytest"),
    ("python", "-m", "compileall"),
    ("python3", "-m", "compileall"),
    ("npm", "test"),
    ("npm", "run", "test"),
    ("npm", "run", "build"),
    ("npm", "run", "lint"),
)
SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b[A-Za-z0-9_=-]{24,}\.[A-Za-z0-9_=-]{16,}\.[A-Za-z0-9_=-]{16,}\b"),
)


def within_cwd(cwd: str | Path, target: str | Path) -> Path:
    root = Path(cwd).resolve()
    path = (root / target).resolve() if not Path(target).is_absolute() else Path(target).resolve()
    if root != path and root not in path.parents:
        raise ValueError(f"path escapes runtime cwd: {target}")
    return path


def relative_to_cwd(cwd: str | Path, target: str | Path) -> str:
    return str(Path(target).resolve().relative_to(Path(cwd).resolve()))


def command_is_allowlisted(command: str) -> tuple[bool, str | None, list[str]]:
    try:
        parts = shlex.split(command)
    except ValueError as exc:
        return False, f"could not parse shell command: {exc}", []
    if not parts:
        return False, "empty shell command", []
    for part in parts:
        if part in DENIED_COMMAND_TOKENS or any(marker in part for marker in [";", "&&", "||", "|", "`", "$("]):
            return False, f"denied shell token: {part}", parts
    executable_name = Path(parts[0]).name
    if executable_name.startswith("python") and tuple(parts[1:3]) in {("-m", "pytest"), ("-m", "compileall")}:
        return True, None, parts
    for prefix in ALLOWLISTED_PREFIXES:
        if tuple(parts[: len(prefix)]) == prefix:
            return True, None, parts
    return False, f"command is outside the allowlist: {command}", parts


def _diff_path(raw: str) -> str | None:
    value = raw.split("\t", 1)[0].strip()
    if value == "/dev/null":
        return None
    if value.startswith(("a/", "b/")):
        value = value[2:]
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value or None


def inspect_unified_diff(cwd: str | Path, diff: str) -> PatchSet:
    files: list[str] = []
    insertions = 0
    deletions = 0
    added_lines: list[str] = []

    for line in diff.splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            for item in parts[2:4]:
                path = _diff_path(item)
                if path and path not in files:
                    files.append(path)
        elif line.startswith("+++ ") or line.startswith("--- "):
            path = _diff_path(line[4:])
            if path and path not in files:
                files.append(path)
        elif line.startswith("+"):
            insertions += 1
            added_lines.append(line[1:])
        elif line.startswith("-"):
            deletions += 1

    if not diff.strip():
        return PatchSet(validationStatus="blocked", reason="empty unified diff")

    try:
        for path in files:
            within_cwd(cwd, path)
    except ValueError as exc:
        return PatchSet(filesChanged=files, insertions=insertions, deletions=deletions, validationStatus="blocked", reason=str(exc))

    added_text = "\n".join(added_lines)
    if any(pattern.search(added_text) for pattern in SECRET_PATTERNS):
        return PatchSet(filesChanged=files, insertions=insertions, deletions=deletions, validationStatus="blocked", reason="secret-like added content detected")

    broad = len(files) > MAX_SAFE_PATCH_FILES or (insertions + deletions) > MAX_SAFE_PATCH_LINES
    if broad:
        return PatchSet(
            filesChanged=files,
            insertions=insertions,
            deletions=deletions,
            validationStatus="requires_approval",
            requiresApproval=True,
            reason="patch exceeds automatic diff-size thresholds",
        )

    return PatchSet(filesChanged=files, insertions=insertions, deletions=deletions, validationStatus="unchecked")


def patchset_requires_approval(cwd: str | Path, diff: str) -> PatchSet:
    return inspect_unified_diff(cwd, diff)


class ToolRegistry:
    def execute(self, cwd: str, proposal: ActionProposal) -> ToolResult:
        kind = ActionKind(proposal.kind)
        if kind == ActionKind.ORIENT:
            return self.repo_search(cwd, str(proposal.params.get("pattern") or proposal.target or "."))
        if kind == ActionKind.BIND:
            return self.repo_read(cwd, str(proposal.params.get("path") or proposal.target))
        if kind == ActionKind.EXPLORE:
            if "url" in proposal.params:
                return self.source_fetch(str(proposal.params["url"]))
            return self.repo_search(cwd, str(proposal.params.get("pattern") or proposal.target or "."))
        if kind == ActionKind.FORAGE:
            return self.repo_search(cwd, str(proposal.params.get("pattern") or proposal.target or "TODO|FIXME|bug"))
        if kind == ActionKind.PATCH:
            return self.apply_patch(cwd, proposal.params)
        if kind == ActionKind.TEST:
            return self.run_shell(cwd, str(proposal.params.get("command") or "pytest"))
        if kind == ActionKind.GIT_STATUS:
            return self.git_status(cwd)
        if kind == ActionKind.GIT_DIFF:
            return self.git_diff(cwd)
        if kind == ActionKind.FINISH:
            return self.artifact_write(cwd, proposal.params)
        if kind in {ActionKind.REST, ActionKind.WITHDRAW}:
            return ToolResult(tool=kind.value, ok=True, output=f"{kind.value} completed; no external tool executed.")
        if kind == ActionKind.ASK_HUMAN:
            return ToolResult(tool="approval_request", ok=True, output=proposal.intent)
        return ToolResult(tool="unknown", ok=False, error=f"unknown action kind: {proposal.kind}")

    def repo_search(self, cwd: str, pattern: str) -> ToolResult:
        root = Path(cwd).resolve()
        command = [
            "rg",
            "--line-number",
            "--hidden",
            "--glob",
            "!node_modules",
            "--glob",
            "!.git",
            "--glob",
            "!.venv",
            pattern,
            ".",
        ]
        try:
            completed = subprocess.run(command, cwd=root, text=True, capture_output=True, timeout=8, check=False)
            output = completed.stdout[:MAX_OUTPUT]
            if completed.returncode not in (0, 1):
                return ToolResult(tool="repo_search", ok=False, output=output, error=completed.stderr[:MAX_OUTPUT], exitCode=completed.returncode)
            return ToolResult(tool="repo_search", ok=True, output=output or "No matching lines found.", exitCode=completed.returncode)
        except FileNotFoundError:
            return self._python_search(root, pattern)
        except subprocess.TimeoutExpired:
            return ToolResult(tool="repo_search", ok=False, error="repo search timed out", exitCode=124)

    def _python_search(self, root: Path, pattern: str) -> ToolResult:
        import re

        try:
            regex = re.compile(pattern)
        except re.error:
            regex = re.compile(re.escape(pattern))
        lines: list[str] = []
        for path in root.rglob("*"):
            if any(part in {".git", "node_modules", ".venv"} for part in path.parts) or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for index, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    lines.append(f"{path.relative_to(root)}:{index}:{line}")
                    if len("\n".join(lines)) > MAX_OUTPUT:
                        return ToolResult(tool="repo_search", ok=True, output="\n".join(lines)[:MAX_OUTPUT])
        return ToolResult(tool="repo_search", ok=True, output="\n".join(lines) or "No matching lines found.")

    def repo_read(self, cwd: str, path: str) -> ToolResult:
        try:
            target = within_cwd(cwd, path)
            if not target.exists() or not target.is_file():
                return ToolResult(tool="repo_read", ok=False, error=f"file not found: {path}")
            text = target.read_text(encoding="utf-8")
            return ToolResult(tool="repo_read", ok=True, output=text[:MAX_OUTPUT])
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return ToolResult(tool="repo_read", ok=False, error=str(exc))

    def source_fetch(self, url: str) -> ToolResult:
        if os.getenv("CNA_ALLOW_NETWORK") != "1":
            return ToolResult(
                tool="source_fetch",
                ok=False,
                status=ToolStatus.BLOCKED,
                error="network source fetch requires CNA_ALLOW_NETWORK=1",
            )
        if not url.startswith(("https://", "http://")):
            return ToolResult(tool="source_fetch", ok=False, status=ToolStatus.BLOCKED, error="only http(s) URLs are allowed")
        try:
            with urllib.request.urlopen(url, timeout=8) as response:  # noqa: S310 - env-gated, http(s)-only adapter.
                body = response.read(MAX_OUTPUT).decode("utf-8", errors="replace")
            return ToolResult(tool="source_fetch", ok=True, output=body, citations=[url])
        except OSError as exc:
            return ToolResult(tool="source_fetch", ok=False, error=str(exc), citations=[url])

    def apply_patch(self, cwd: str, params: dict[str, Any]) -> ToolResult:
        if params.get("unifiedDiff"):
            return self.apply_unified_diff(cwd, str(params["unifiedDiff"]))
        conversion = self._find_replace_to_diff(cwd, params)
        if isinstance(conversion, ToolResult):
            return conversion
        return self.apply_unified_diff(cwd, conversion)

    def _find_replace_to_diff(self, cwd: str, params: dict[str, Any]) -> str | ToolResult:
        path = str(params.get("path") or "")
        find = str(params.get("find") or "")
        replace = str(params.get("replace") or "")
        if not path or not find:
            return ToolResult(tool="apply_patch", ok=False, error="patch requires path and find text")
        try:
            target = within_cwd(cwd, path)
            text = target.read_text(encoding="utf-8")
            if find not in text:
                return ToolResult(tool="apply_patch", ok=False, error=f"find text not present in {path}")
            updated = text.replace(find, replace, 1)
            rel = relative_to_cwd(cwd, target)
            return "".join(
                difflib.unified_diff(
                    text.splitlines(keepends=True),
                    updated.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                )
            )
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return ToolResult(tool="apply_patch", ok=False, error=str(exc))

    def apply_unified_diff(self, cwd: str, diff: str) -> ToolResult:
        patch_set = inspect_unified_diff(cwd, diff)
        if patch_set.validationStatus == "blocked":
            return ToolResult(tool="apply_patch", ok=False, status=ToolStatus.BLOCKED, error=patch_set.reason, patchSet=patch_set)
        if patch_set.requiresApproval:
            return ToolResult(tool="apply_patch", ok=False, status=ToolStatus.BLOCKED, error=patch_set.reason, patchSet=patch_set)

        root = Path(cwd).resolve()
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
                handle.write(diff)
                patch_path = Path(handle.name)
            check = subprocess.run(["git", "apply", "--check", str(patch_path)], cwd=root, text=True, capture_output=True, timeout=12, check=False)
            if check.returncode != 0:
                failed = patch_set.model_copy(update={"validationStatus": "blocked", "reason": (check.stderr or check.stdout or "git apply --check failed")[:MAX_OUTPUT]})
                return ToolResult(tool="apply_patch", ok=False, status=ToolStatus.BLOCKED, error=failed.reason, exitCode=check.returncode, patchSet=failed)
            apply = subprocess.run(["git", "apply", str(patch_path)], cwd=root, text=True, capture_output=True, timeout=12, check=False)
            if apply.returncode != 0:
                failed = patch_set.model_copy(update={"validationStatus": "blocked", "reason": (apply.stderr or apply.stdout or "git apply failed")[:MAX_OUTPUT]})
                return ToolResult(tool="apply_patch", ok=False, error=failed.reason, exitCode=apply.returncode, patchSet=failed)
            applied = patch_set.model_copy(update={"validationStatus": "applied"})
            changed = applied.filesChanged
            return ToolResult(tool="apply_patch", ok=True, output=f"applied unified diff to {len(changed)} file(s)", changedFiles=changed, patchSet=applied)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failed = patch_set.model_copy(update={"validationStatus": "blocked", "reason": str(exc)})
            return ToolResult(tool="apply_patch", ok=False, error=str(exc), patchSet=failed)
        finally:
            try:
                if patch_path:
                    patch_path.unlink()
            except Exception:
                pass

    def run_shell(self, cwd: str, command: str) -> ToolResult:
        allowed, reason, parts = command_is_allowlisted(command)
        if not allowed:
            return ToolResult(tool="run_shell", ok=False, status=ToolStatus.BLOCKED, error=reason)
        try:
            completed = subprocess.run(parts, cwd=Path(cwd).resolve(), text=True, capture_output=True, timeout=35, check=False)
            output = (completed.stdout + completed.stderr)[-MAX_OUTPUT:]
            return ToolResult(
                tool="run_shell",
                ok=completed.returncode == 0,
                output=output,
                error=None if completed.returncode == 0 else "command failed",
                exitCode=completed.returncode,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(tool="run_shell", ok=False, error="command timed out", exitCode=124)
        except OSError as exc:
            return ToolResult(tool="run_shell", ok=False, error=str(exc))

    def git_status(self, cwd: str) -> ToolResult:
        try:
            completed = subprocess.run(["git", "status", "--short", "--branch"], cwd=Path(cwd).resolve(), text=True, capture_output=True, timeout=8, check=False)
            return ToolResult(
                tool="git_status",
                ok=completed.returncode == 0,
                output=(completed.stdout + completed.stderr)[:MAX_OUTPUT],
                error=None if completed.returncode == 0 else "git status failed",
                exitCode=completed.returncode,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ToolResult(tool="git_status", ok=False, error=str(exc))

    def git_diff(self, cwd: str) -> ToolResult:
        try:
            output, returncode = git_diff_with_untracked(cwd)
            return ToolResult(
                tool="git_diff",
                ok=returncode == 0,
                output=output[-MAX_OUTPUT:],
                error=None if returncode == 0 else "git diff failed",
                exitCode=returncode,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ToolResult(tool="git_diff", ok=False, error=str(exc))

    def artifact_write(self, cwd: str, params: dict[str, Any]) -> ToolResult:
        name = str(params.get("name") or "run-summary.md")
        content = str(params.get("content") or "")
        safe_name = name.replace("/", "-").replace("..", ".")
        try:
            directory = within_cwd(cwd, str(params.get("directory") or ".cna-artifacts"))
            directory.mkdir(parents=True, exist_ok=True)
            target = within_cwd(cwd, directory / safe_name)
            target.write_text(content, encoding="utf-8")
            rel = relative_to_cwd(cwd, target)
            return ToolResult(tool="artifact_write", ok=True, output=f"wrote {rel}", artifact=rel, changedFiles=[rel])
        except (OSError, ValueError) as exc:
            return ToolResult(tool="artifact_write", ok=False, error=str(exc))


def git_diff_with_untracked(cwd: str | Path) -> tuple[str, int]:
    root = Path(cwd).resolve()
    diff = subprocess.run(["git", "diff", "--", "."], cwd=root, text=True, capture_output=True, timeout=10, check=False)
    output = diff.stdout + diff.stderr
    if diff.returncode != 0:
        return output, diff.returncode

    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard", "--", "."], cwd=root, text=True, capture_output=True, timeout=10, check=False)
    if untracked.returncode != 0:
        return (output + untracked.stdout + untracked.stderr)[-MAX_DIFF_OUTPUT:], untracked.returncode

    for path in [line for line in untracked.stdout.splitlines() if _show_untracked_diff(line)][:20]:
        file_diff = subprocess.run(
            ["git", "diff", "--no-index", "--", "/dev/null", path],
            cwd=root,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        output += file_diff.stdout + file_diff.stderr
        if len(output) > MAX_DIFF_OUTPUT:
            return output[-MAX_DIFF_OUTPUT:], 0
    return output[-MAX_DIFF_OUTPUT:], 0


def _show_untracked_diff(path: str) -> bool:
    parts = set(Path(path).parts)
    if parts & IGNORED_UNTRACKED_PARTS:
        return False
    return not path.endswith((".pyc", ".pyo", ".DS_Store"))
