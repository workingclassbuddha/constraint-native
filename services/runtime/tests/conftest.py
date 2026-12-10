from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_state_dir(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test's default trust store out of the real user's state directory."""
    state = tmp_path_factory.mktemp("cna-state")
    monkeypatch.setenv("CNA_STATE_DIR", str(state))
    return state
