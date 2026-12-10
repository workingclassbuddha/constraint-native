"""The Mac app finds the Python runtime by checking for files at fixed paths. Swift isn't compiled in Linux CI, so
this pins those paths here: when a runtime file moves (as api.py did when it became a package), this fails instead of the
app quietly failing to start its runtime."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SWIFT_SOURCES = REPO / "apps" / "macos" / "ConstraintNative" / "Sources"


def _launcher_sources():
    yield from SWIFT_SOURCES.rglob("*.swift")
    yield from (REPO / "bin").iterdir()
    yield from (REPO / "scripts").glob("*.sh")


def test_every_runtime_path_the_mac_app_and_launchers_check_exists():
    referenced = set()
    for source in _launcher_sources():
        text = source.read_text(encoding="utf-8")
        referenced.update(re.findall(r'"(services/runtime/[^"$]+)"', text))
        referenced.update(re.findall(r'/(services/runtime/runtime/[\w./]+\.py)', text))

    assert referenced, "expected the Mac app to reference runtime paths"
    missing = sorted(path for path in referenced if not (REPO / path).exists())
    assert missing == []
