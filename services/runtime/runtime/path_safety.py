from __future__ import annotations

import os
import posixpath
import shutil
import stat
import unicodedata
from pathlib import Path


DEFAULT_IGNORED_DIRS = {
    ".git",
    ".cna",
    ".cna-artifacts",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "dist",
    "build",
    ".build",
}


def find_symlinks(root: str | Path, ignored_dirs: set[str] | None = None) -> list[Path]:
    base = Path(root)
    ignored = DEFAULT_IGNORED_DIRS if ignored_dirs is None else ignored_dirs
    found: list[Path] = []
    if base.is_symlink():
        return [base]
    for item in base.rglob("*"):
        parts = set(item.relative_to(base).parts[:-1])
        if parts & ignored:
            continue
        if item.is_symlink():
            found.append(item)
    return found


def reject_symlinks(root: str | Path, label: str = "workspace", ignored_dirs: set[str] | None = None) -> None:
    found = find_symlinks(root, ignored_dirs=ignored_dirs)
    if not found:
        return
    relative = _relative_or_name(found[0], Path(root))
    raise ValueError(f"{label}_symlink_rejected: refusing to copy symlink at {relative}")


def safe_copy_tree(source: str | Path, destination: str | Path, label: str = "workspace", ignored_dirs: set[str] | None = None) -> None:
    src = Path(source)
    dst = Path(destination)
    ignored = DEFAULT_IGNORED_DIRS if ignored_dirs is None else ignored_dirs
    if dst.exists():
        raise FileExistsError(f"destination already exists: {dst}")
    if src.is_symlink():
        raise ValueError(f"{label}_symlink_rejected: refusing to copy symlink at {src.name}")
    dst.mkdir(parents=True)
    try:
        _copy_directory(src, dst, src, label, ignored)
        reject_symlinks(src, label=label, ignored_dirs=ignored)
    except Exception:
        shutil.rmtree(dst, ignore_errors=True)
        raise


def _relative_or_name(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _copy_directory(source: Path, destination: Path, root: Path, label: str, ignored_dirs: set[str]) -> None:
    reject_symlinks(source, label=label, ignored_dirs=ignored_dirs)
    for entry in source.iterdir():
        if entry.name in ignored_dirs:
            continue
        relative = _relative_or_name(entry, root)
        if entry.is_symlink():
            raise ValueError(f"{label}_symlink_rejected: refusing to copy symlink at {relative}")
        target = destination / entry.name
        if entry.is_dir():
            target.mkdir()
            _copy_directory(entry, target, root, label, ignored_dirs)
        elif entry.is_file():
            _copy_regular_file(entry, target, root, label)
            _reject_immediate_symlinks(source, root, label, ignored_dirs)
    _reject_immediate_symlinks(source, root, label, ignored_dirs)


def _copy_regular_file(source: Path, destination: Path, root: Path, label: str) -> None:
    relative = _relative_or_name(source, root)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        if source.is_symlink():
            raise ValueError(f"{label}_symlink_rejected: refusing to copy symlink at {relative}") from exc
        raise
    try:
        source_stat = os.fstat(fd)
        if not stat.S_ISREG(source_stat.st_mode):
            raise ValueError(f"{label}_copy_rejected: refusing to copy non-regular file at {relative}")
        with os.fdopen(fd, "rb", closefd=True) as reader, destination.open("xb") as writer:
            shutil.copyfileobj(reader, writer)
        shutil.copystat(source, destination, follow_symlinks=False)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _reject_immediate_symlinks(directory: Path, root: Path, label: str, ignored_dirs: set[str]) -> None:
    for item in directory.iterdir():
        if item.name in ignored_dirs:
            continue
        if item.is_symlink():
            relative = _relative_or_name(item, root)
            raise ValueError(f"{label}_symlink_rejected: refusing to copy symlink at {relative}")


def normalize_policy_path(path: str) -> str | None:
    """Normalise a policy target path; return ``None`` if a relative path escapes its root.

    Used before every scope comparison (Phase 1 Task 5) so ``src/../secrets`` is checked as ``secrets``
    and ``a/../../x`` can never satisfy a workspace-root scope. Unicode is NFC-normalised so visually equal
    paths compare equal.
    """
    value = unicodedata.normalize("NFC", (path or ".").replace("\\", "/"))
    normalized = posixpath.normpath(value)
    if normalized.startswith("//"):
        # normpath keeps exactly two leading slashes (POSIX leaves "//x" implementation-defined), but on Linux and
        # macOS "//etc" is "/etc". Without this, "//etc/passwd" slipped past a "/etc" deny scope (Phase 3 Task 4).
        normalized = "/" + normalized.lstrip("/")
    if not normalized.startswith("/") and (normalized == ".." or normalized.startswith("../")):
        return None
    return normalized


def scope_contains(target: str, scope: str) -> bool:
    """True when ``target`` lies within ``scope`` after normalisation of both."""
    normalized_target = normalize_policy_path(target)
    normalized_scope = normalize_policy_path(scope)
    if normalized_target is None or normalized_scope is None:
        return False
    if normalized_target.startswith("/") != normalized_scope.startswith("/"):
        return False
    if normalized_scope == ".":
        return True
    if normalized_scope == "/":
        return True
    return normalized_target == normalized_scope or normalized_target.startswith(normalized_scope.rstrip("/") + "/")
