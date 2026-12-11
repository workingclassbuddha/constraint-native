"""The agent capsule copy: links that stay inside the project are kept, links out of it are refused with a list.

Before, any symlink anywhere stopped a launch with a one-line error naming only the first, so a project with a
``venv/`` folder or an ``AGENTS.md -> CLAUDE.md`` link couldn't be launched; a hard-linked file's contents were
copied wherever its other link pointed (red-team RT-W5); and every folder re-scanned its whole subtree, so the copy
grew quadratically with depth.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from runtime import path_safety
from runtime.path_safety import WorkspaceCopyError, plan_copy, safe_copy_tree


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text("instructions\n", encoding="utf-8")
    return root


def test_a_link_inside_the_project_is_kept_and_still_points_inside_the_copy(project: Path, tmp_path: Path):
    (project / "AGENTS.md").symlink_to("CLAUDE.md")
    (project / "src" / "lib").symlink_to(project / "src", target_is_directory=True)  # absolute, into the project

    safe_copy_tree(project, tmp_path / "copy")

    copy = tmp_path / "copy"
    assert (copy / "AGENTS.md").is_symlink()
    assert (copy / "AGENTS.md").read_text(encoding="utf-8") == "instructions\n"
    lib = copy / "src" / "lib"
    assert lib.is_symlink()
    assert not os.path.isabs(os.readlink(lib)), "absolute links into the project are rewritten as relative links"
    assert Path(os.path.realpath(lib)) == Path(os.path.realpath(copy / "src"))


def test_a_link_loop_inside_the_project_is_copied_without_being_followed(project: Path, tmp_path: Path):
    (project / "src" / "self").symlink_to(".", target_is_directory=True)

    safe_copy_tree(project, tmp_path / "copy")

    assert (tmp_path / "copy" / "src" / "self").is_symlink()


def test_links_out_of_the_project_are_all_listed_and_nothing_is_copied(project: Path, tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (project / "notes").symlink_to(outside, target_is_directory=True)
    (project / "src" / "key").symlink_to(outside / "id_rsa")
    (project / "up").symlink_to("../outside")

    with pytest.raises(WorkspaceCopyError) as raised:
        safe_copy_tree(project, tmp_path / "copy")

    error = raised.value
    assert error.code == "workspace_symlink_rejected"
    assert sorted(error.paths) == ["notes", "src/key", "up"]
    assert "3 symlinks in the workspace point outside it" in error.message
    assert f"notes -> {outside}" in error.message
    assert "--workspace PATH" in error.message
    assert str(error).startswith("workspace_symlink_rejected: ")
    assert not (tmp_path / "copy").exists()


def test_a_long_list_of_outside_links_is_shortened(project: Path, tmp_path: Path):
    for index in range(14):
        (project / f"link{index:02d}").symlink_to(tmp_path)

    with pytest.raises(WorkspaceCopyError) as raised:
        plan_copy(project)

    assert "... and 4 more" in raised.value.message
    assert len(raised.value.paths) == 14


def test_a_hard_link_to_a_file_outside_the_project_is_refused(project: Path, tmp_path: Path):
    secret = tmp_path / "token"
    secret.write_text("secret\n", encoding="utf-8")
    os.link(secret, project / "innocent.txt")

    with pytest.raises(WorkspaceCopyError) as raised:
        safe_copy_tree(project, tmp_path / "copy")

    assert raised.value.code == "workspace_hardlink_rejected"
    assert raised.value.paths == ["innocent.txt"]
    assert "cp -p FILE FILE.tmp" in raised.value.message
    assert not (tmp_path / "copy").exists()


def test_hard_links_that_all_stay_inside_the_project_are_copied(project: Path, tmp_path: Path):
    target = project / "target" / "debug"
    target.mkdir(parents=True)
    (target / "libapp.rlib").write_text("artifact\n", encoding="utf-8")
    os.link(target / "libapp.rlib", target / "libapp-copy.rlib")

    safe_copy_tree(project, tmp_path / "copy")

    assert (tmp_path / "copy" / "target" / "debug" / "libapp-copy.rlib").read_text(encoding="utf-8") == "artifact\n"


def test_a_hard_link_into_a_skipped_folder_is_refused(project: Path, tmp_path: Path):
    (project / "node_modules").mkdir()
    (project / "node_modules" / "store.js").write_text("module\n", encoding="utf-8")
    os.link(project / "node_modules" / "store.js", project / "src" / "vendored.js")

    with pytest.raises(WorkspaceCopyError, match="workspace_hardlink_rejected"):
        plan_copy(project)


def test_a_workspace_that_is_itself_a_symlink_is_refused(project: Path, tmp_path: Path):
    alias = tmp_path / "alias"
    alias.symlink_to(project, target_is_directory=True)

    with pytest.raises(WorkspaceCopyError, match="Pass the folder it points to"):
        safe_copy_tree(alias, tmp_path / "copy")


def test_a_file_replaced_between_planning_and_copying_is_refused(project: Path, tmp_path: Path, monkeypatch):
    original = path_safety._copy_regular_file
    secret = tmp_path / "secret"
    secret.write_text("secret\n", encoding="utf-8")

    def swap_then_copy(source, destination, root, label, **kwargs):
        if source.name == "app.py":
            replacement = tmp_path / "replacement"
            replacement.write_text("swapped\n", encoding="utf-8")
            os.replace(replacement, source)  # same path, different file
        original(source, destination, root, label, **kwargs)

    monkeypatch.setattr(path_safety, "_copy_regular_file", swap_then_copy)

    with pytest.raises(WorkspaceCopyError, match="was replaced while it was being copied"):
        safe_copy_tree(project, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_the_copy_walks_each_folder_a_fixed_number_of_times(project: Path, tmp_path: Path, monkeypatch):
    for a in range(4):
        for b in range(4):
            leaf = project / f"pkg{a}" / f"mod{b}" / "deep"
            leaf.mkdir(parents=True)
            (leaf / "f.py").write_text("x = 1\n", encoding="utf-8")
    folders = sum(1 for path in project.rglob("*") if path.is_dir()) + 1
    calls = 0
    real_scandir = os.scandir

    def counting_scandir(path):
        nonlocal calls
        calls += 1
        return real_scandir(path)

    monkeypatch.setattr(path_safety.os, "scandir", counting_scandir)
    safe_copy_tree(project, tmp_path / "copy")

    # One walk to plan, one to re-check at the end: linear in the number of folders, whatever the depth.
    assert calls == 2 * folders


def test_each_copied_file_is_closed_exactly_once(project: Path, tmp_path: Path, monkeypatch):
    # Closing a descriptor number twice can close a file another thread has just been given that number for.
    real_close = os.close
    closed_twice: list[int] = []

    def checking_close(fd: int) -> None:
        try:
            os.fstat(fd)
        except OSError:
            closed_twice.append(fd)
        real_close(fd)

    monkeypatch.setattr(path_safety.os, "close", checking_close)
    safe_copy_tree(project, tmp_path / "copy")

    assert closed_twice == []


def test_a_pipe_swapped_in_after_planning_is_refused_without_hanging(project: Path, tmp_path: Path, monkeypatch):
    original = path_safety._copy_regular_file

    def swap_in_a_pipe(source, destination, root, label, **kwargs):
        if source.name == "app.py":
            source.unlink()
            os.mkfifo(source)  # nothing will ever write to it: a blocking open would wait forever
        original(source, destination, root, label, **kwargs)

    monkeypatch.setattr(path_safety, "_copy_regular_file", swap_in_a_pipe)

    with pytest.raises(WorkspaceCopyError, match="refusing to copy non-regular file"):
        safe_copy_tree(project, tmp_path / "copy")


def test_hard_link_advice_covers_a_virtual_environment(project: Path, tmp_path: Path):
    cache = tmp_path / "uv-cache"
    cache.mkdir()
    (project / "venv" / "lib").mkdir(parents=True)
    for index in range(3):
        (cache / f"mod{index}.py").write_text("x = 1\n", encoding="utf-8")
        os.link(cache / f"mod{index}.py", project / "venv" / "lib" / f"mod{index}.py")

    with pytest.raises(WorkspaceCopyError) as raised:
        plan_copy(project)

    assert "3 files in the workspace are hard links" in raised.value.message
    assert "delete and recreate it as .venv" in raised.value.message


def test_a_hard_linked_dot_venv_is_not_copied_so_it_is_not_refused(project: Path, tmp_path: Path):
    cache = tmp_path / "uv-cache"
    cache.mkdir()
    (cache / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (project / ".venv").mkdir()
    os.link(cache / "mod.py", project / ".venv" / "mod.py")

    safe_copy_tree(project, tmp_path / "copy")

    assert not (tmp_path / "copy" / ".venv").exists()
