"""Per-user state locations that live outside any repository an agent works on.

Threat T-K1: the signing key must not sit inside the repo tree, because launched agents start in a capsule
under ``<repo>/.cna`` and can walk up to it. ``CNA_STATE_DIR`` overrides the default.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def default_state_dir() -> Path:
    configured = os.getenv("CNA_STATE_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    home = Path(os.getenv("HOME") or Path.home())
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "ConstraintNative"
    xdg = os.getenv("XDG_STATE_HOME")
    if xdg:
        return Path(xdg).expanduser() / "constraint-native"
    return home / ".local" / "state" / "constraint-native"


def default_trust_dir() -> Path:
    return default_state_dir() / "trust"


def ensure_private_dir(path: Path, restrict_existing: bool = False) -> Path:
    """Create ``path`` (and parents); restrict the leaf to the owner if we created it.

    An existing directory is only tightened when ``restrict_existing`` is set (used for our own default
    trust dir), so a user-chosen key location such as ``~/trust.key`` never re-permissions ``~``.
    """
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if not existed or restrict_existing:
        try:
            path.chmod(0o700)
        except OSError:
            pass
    return path


def is_within(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False
