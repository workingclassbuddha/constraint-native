"""Source checkout onboarding, without downloads or real agent processes."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture()
def checkout(tmp_path):
    repo = tmp_path / "first checkout"
    repo.mkdir()
    shutil.copy2(ROOT / "quickstart", repo)
    for name in ("bin", "scripts", "services"):
        (repo / name).symlink_to(ROOT / name, target_is_directory=True)
    return repo


def run(checkout, *args):
    return subprocess.run(
        [str(checkout / "quickstart"), *args], cwd=checkout.parent, text=True, capture_output=True,
        env=os.environ | {"PIP_NO_INDEX": "1", "CNA_PYTHON": "/unused", "TMPDIR": str(checkout.parent)},
        timeout=45, check=False,
    )


def test_help_and_unknown_arguments_never_install(checkout):
    assert run(checkout, "--help").returncode == 0
    assert run(checkout, "--launch").returncode == 2
    assert not (checkout / ".venv").exists()


def test_quickstart_preserves_an_unrelated_directory(checkout):
    folder = checkout / ".venv"
    folder.mkdir()
    (folder / "keep").write_text("original")
    result = run(checkout)
    assert result.returncode != 0
    assert "fresh checkout" in result.stderr
    assert list(folder.iterdir()) == [folder / "keep"]


def test_quickstart_reuses_python_and_verifies_before_suggesting_preview(checkout):
    # Forward to the test interpreter, rejecting any attempt to install into it.
    python = checkout / ".venv/bin/python"
    python.parent.mkdir(parents=True)
    (checkout / ".venv/pyvenv.cfg").touch()
    python.write_text(
        '#!/bin/sh\nif [ "$2" = pip ]; then exit 1; fi\n'
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    python.chmod(0o700)
    result = run(checkout)
    assert result.returncode == 0, result.stderr
    assert "No downloads needed" in result.stdout
    assert result.stdout.index("Two signed trial decisions verified") < result.stdout.index("launch codex --preview")
    if sys.platform == "linux":
        assert "no OS sandbox" in result.stdout
