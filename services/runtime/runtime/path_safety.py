from __future__ import annotations

import os
import posixpath
import shutil
import stat
import unicodedata
from dataclasses import dataclass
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


def is_env_file(name: str) -> bool:
    """Match dotenv basenames, including local overrides and example templates."""
    folded = name.casefold()
    return folded == ".env" or folded.startswith(".env.")


def find_symlinks(root: str | Path, ignored_dirs: set[str] | None = None) -> list[Path]:
    """Every symlink under ``root`` (inside or outside it), skipping ignored folders."""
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


class WorkspaceCopyError(ValueError):
    """A folder that can't be copied safely. ``str()`` starts with a stable code (``workspace_symlink_rejected``)."""

    def __init__(self, code: str, message: str, paths: list[str] | None = None) -> None:
        self.code = code
        self.message = message
        self.paths = paths or []
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class _PlannedEntry:
    relative: Path
    kind: str  # "dir", "file" or "link"
    device: int
    inode: int
    link_target: str | None = None


_MAX_LISTED = 10


def plan_copy(
    source: str | Path,
    label: str = "workspace",
    ignored_dirs: set[str] | None = None,
    *,
    exclude_env_files: bool = False,
    excluded_env: list[Path] | None = None,
) -> list[_PlannedEntry]:
    """Walk ``source`` once and return what a safe copy would contain, or raise ``WorkspaceCopyError``.

    * Symlinks that resolve inside ``source`` are kept, rewritten as relative links, so they still point inside the
      copy. Symlinks that resolve outside it are refused, all of them listed in one error.
    * A regular file with more than one hard link is refused when some of its links aren't inside ``source`` (where
      the walk would have seen them): its contents could come from anywhere (red-team scenario RT-W5). Files whose
      links are all inside, such as a Rust ``target/`` folder, are copied.
    * Sockets, FIFOs and devices are skipped, as before.
    * With exclude_env_files, omit dotenv files, matching symlinks and aliases of their data. Append
      withheld relative paths to excluded_env if supplied. Ordinary directories are still traversed.
    """
    src = Path(source)
    ignored = DEFAULT_IGNORED_DIRS if ignored_dirs is None else ignored_dirs
    if src.is_symlink():
        raise WorkspaceCopyError(
            f"{label}_symlink_rejected",
            f"the {label} folder itself is a symlink ({src}). Pass the folder it points to instead.",
            [str(src)],
        )
    root_real = Path(os.path.realpath(src))
    plan: list[_PlannedEntry] = []
    external: list[tuple[str, str]] = []
    linked: dict[tuple[int, int], list[str]] = {}
    link_counts: dict[tuple[int, int], int] = {}

    withheld: set[Path] = set()
    env_ids: set[tuple[int, int]] = set()
    link_targets: dict[Path, Path] = {}

    def target_stat(resolved: Path) -> os.stat_result | None:
        # Called only for resolved paths inside the source. Never open the target or log its name.
        try:
            return resolved.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            raise WorkspaceCopyError(f"{label}_copy_rejected", "could not check a link for environment data") from None

    def walk(relative_dir: Path) -> None:
        with os.scandir(src / relative_dir) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                if entry.name in ignored:
                    continue
                relative = relative_dir / entry.name
                info = entry.stat(follow_symlinks=False)
                env_name = exclude_env_files and is_env_file(entry.name)
                if stat.S_ISLNK(info.st_mode):
                    resolved = Path(os.path.realpath(entry.path))
                    internal = resolved == root_real or root_real in resolved.parents
                    if env_name:
                        withheld.add(relative)
                        # An in-tree .env symlink can give a file with an ordinary name a second identity.
                        target_info = target_stat(resolved) if internal else None
                        if target_info and stat.S_ISREG(target_info.st_mode):
                            env_ids.add((target_info.st_dev, target_info.st_ino))
                    elif internal:
                        if exclude_env_files:
                            link_targets[relative] = resolved
                        target = os.path.relpath(resolved, root_real / relative_dir)
                        plan.append(_PlannedEntry(relative, "link", info.st_dev, info.st_ino, target))
                    else:
                        raw = os.readlink(entry.path)
                        if exclude_env_files and is_env_file(Path(raw).name):
                            raw = "[environment file]"
                        external.append((str(relative), raw))
                elif stat.S_ISDIR(info.st_mode):
                    plan.append(_PlannedEntry(relative, "dir", info.st_dev, info.st_ino))
                    walk(relative)
                elif stat.S_ISREG(info.st_mode):
                    if env_name:
                        withheld.add(relative)
                        env_ids.add((info.st_dev, info.st_ino))
                        continue
                    plan.append(_PlannedEntry(relative, "file", info.st_dev, info.st_ino))
                    if info.st_nlink > 1:
                        key = (info.st_dev, info.st_ino)
                        linked.setdefault(key, []).append(str(relative))
                        link_counts[key] = info.st_nlink

    walk(Path("."))
    # Discover all protected inodes before filtering: aliases may sort before the dotenv entry.
    if env_ids:
        withheld.update(entry.relative for entry in plan if entry.kind == "file" and (entry.device, entry.inode) in env_ids)
    for relative, resolved in link_targets.items():
        env_target = is_env_file(resolved.name)
        if not (env_ids or env_target):
            continue
        target_info = target_stat(resolved)
        if env_target and (target_info is None or not stat.S_ISDIR(target_info.st_mode)):
            withheld.add(relative)
        elif target_info and (target_info.st_dev, target_info.st_ino) in env_ids:
            withheld.add(relative)
    if withheld:
        if excluded_env is not None:
            excluded_env.extend(sorted(withheld))
        plan = [entry for entry in plan if entry.relative not in withheld]

    outside_links = sorted(path for key, paths in linked.items() if key not in env_ids and len(paths) < link_counts[key] for path in paths)
    if external:
        lines = [f"  {path} -> {target}" for path, target in external]
        one = len(external) == 1
        raise WorkspaceCopyError(
            f"{label}_symlink_rejected",
            f"{_count(len(external), 'symlink')} in the {label} {'points' if one else 'point'} outside it, so "
            f"{'it' if one else 'they'} can't be copied into the agent's sandbox:\n{_listing(lines)}\n"
            f"Remove or move {'it' if one else 'them'}, or launch from a folder that doesn't contain "
            f"{'it' if one else 'them'} (--workspace PATH).",
            [path for path, _ in external],
        )
    if outside_links:
        one = len(outside_links) == 1
        raise WorkspaceCopyError(
            f"{label}_hardlink_rejected",
            f"{_count(len(outside_links), 'file')} in the {label} {'is a hard link' if one else 'are hard links'} to a "
            f"file outside it (or in a skipped folder such as node_modules), so {'its' if one else 'their'} contents "
            f"could come from anywhere:\n{_listing(['  ' + path for path in outside_links])}\n"
            "If they're a virtual environment or package cache (uv and pnpm hard-link packages), delete and recreate it "
            "as .venv, which isn't copied, or move it out of the folder. Otherwise replace "
            f"{'it' if one else 'each'} with a plain copy (cp -p FILE FILE.tmp && mv FILE.tmp FILE), or launch from a "
            f"folder that doesn't contain {'it' if one else 'them'}.",
            outside_links,
        )
    return plan


def reject_symlinks(root: str | Path, label: str = "workspace", ignored_dirs: set[str] | None = None) -> None:
    """Raise ``WorkspaceCopyError`` if ``root`` couldn't be copied safely (see ``plan_copy``)."""
    plan_copy(root, label=label, ignored_dirs=ignored_dirs)


def safe_copy_tree(
    source: str | Path,
    destination: str | Path,
    label: str = "workspace",
    ignored_dirs: set[str] | None = None,
    *,
    exclude_env_files: bool = False,
    excluded_env: list[Path] | None = None,
) -> None:
    """Copy ``source`` to a new ``destination`` without following links out of it.

    One walk plans the copy (and refuses unsafe links up front, before anything is written); each entry is then
    copied once. Files are opened without following symlinks and must be the same file the plan saw, and a final
    walk refuses anything unsafe that appeared while copying. On any error the destination is removed.
    """
    src = Path(source)
    dst = Path(destination)
    ignored = DEFAULT_IGNORED_DIRS if ignored_dirs is None else ignored_dirs
    if dst.exists():
        raise FileExistsError(f"destination already exists: {dst}")
    plan = plan_copy(src, label=label, ignored_dirs=ignored, exclude_env_files=exclude_env_files, excluded_env=excluded_env)
    dst.mkdir(parents=True)
    try:
        for entry in plan:
            target = dst / entry.relative
            if entry.kind == "dir":
                target.mkdir()
            elif entry.kind == "link":
                assert entry.link_target is not None
                os.symlink(entry.link_target, target)
            else:
                _copy_regular_file(src / entry.relative, target, src, label, expected=(entry.device, entry.inode))
        # Only the first pass contributes to the caller's count. An alias may have become
        # protected after planning, in which case we must discard the copy already made.
        rechecked: list[Path] = []
        plan_copy(src, label=label, ignored_dirs=ignored, exclude_env_files=exclude_env_files, excluded_env=rechecked)
        if rechecked and set(rechecked).intersection(entry.relative for entry in plan):
            raise WorkspaceCopyError(f"{label}_copy_rejected", "environment file links changed during the copy")
    except Exception:
        shutil.rmtree(dst, ignore_errors=True)
        raise


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _listing(lines: list[str]) -> str:
    shown = lines[:_MAX_LISTED]
    if len(lines) > _MAX_LISTED:
        shown.append(f"  ... and {len(lines) - _MAX_LISTED} more")
    return "\n".join(shown)


def _relative_or_name(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _copy_regular_file(source: Path, destination: Path, root: Path, label: str, expected: tuple[int, int] | None = None) -> None:
    relative = _relative_or_name(source, root)
    # O_NOFOLLOW: refuse a file that became a symlink. O_NONBLOCK: don't hang on a FIFO swapped in after planning
    # (the fstat check below then refuses it).
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        if source.is_symlink():
            raise WorkspaceCopyError(f"{label}_symlink_rejected", f"{relative} became a symlink while it was being copied", [relative]) from exc
        raise
    try:
        source_stat = os.fstat(fd)
        if not stat.S_ISREG(source_stat.st_mode):
            raise WorkspaceCopyError(f"{label}_copy_rejected", f"refusing to copy non-regular file at {relative}", [relative])
        if expected is not None and (source_stat.st_dev, source_stat.st_ino) != expected:
            raise WorkspaceCopyError(f"{label}_copy_rejected", f"{relative} was replaced while it was being copied", [relative])
        if hasattr(os, "O_NONBLOCK"):
            os.set_blocking(fd, True)
        reader = os.fdopen(fd, "rb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    # From here the file object owns the descriptor and closes it exactly once. Closing it again by number could
    # close a file another thread has just opened and been given the same number.
    with reader, destination.open("xb") as writer:
        shutil.copyfileobj(reader, writer)
    shutil.copystat(source, destination, follow_symlinks=False)


def normalize_policy_path(path: str) -> str | None:
    """Normalise a policy target path; return ``None`` if a relative path escapes its root.

    Used before every scope comparison so ``src/../secrets`` is checked as ``secrets``
    and ``a/../../x`` can never satisfy a workspace-root scope. Unicode is NFC-normalised so visually equal
    paths compare equal.
    """
    value = unicodedata.normalize("NFC", (path or ".").replace("\\", "/"))
    normalized = posixpath.normpath(value)
    if normalized.startswith("//"):
        # normpath keeps exactly two leading slashes (POSIX leaves "//x" implementation-defined), but on Linux and
        # macOS "//etc" is "/etc". Without this, "//etc/passwd" slipped past a "/etc" deny scope.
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
