"""
Collective Constraint Memory — Civilizational Scar

When a session ends in COLLAPSED state its failure inscription is written to
collective.json next to the runtime SQLite DB (override with CNA_COLLECTIVE_PATH). Future sessions read this and receive
a prior constraint adjustment — inherited damage from past failures.

The collective acts as civilizational memory: individual failures become
warnings that protect all future agents in the system. Inscriptions decay
exponentially (half-life: 7 days) so old failures fade without vanishing
entirely. A session that begins after many recent collapses starts with
slightly higher scar, making it more cautious before it has earned trust.

This is an engineering control, not a metaphysical claim. The prior_scar()
value is bounded to 0.15 so it nudges rather than dominates initial state.
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path



def collective_path() -> Path:
    """Next to the runtime DB, so collective state stays with the repo's other runtime state (claim C-L1)."""
    configured = os.getenv("CNA_COLLECTIVE_PATH")
    if configured:
        return Path(configured).expanduser()
    return Path(os.getenv("CNA_SQLITE_PATH", ".cna/runtime.sqlite3")).expanduser().parent / "collective.json"


DECAY_HALF_LIFE_DAYS = 7.0
DECAY_CUTOFF_DAYS = 28.0
MAX_INSCRIPTIONS = 200
MAX_PRIOR_SCAR = 0.15


@dataclass
class FailureInscription:
    session_id: str
    timestamp: str
    final_lambda: float
    final_gamma: float
    final_theta: float
    final_scar: float
    failure_reason: str
    task_keywords: list[str]


def _load(path: Path | None = None) -> list[FailureInscription]:
    path = path or collective_path()
    try:
        data = json.loads(path.read_text())
        return [FailureInscription(**item) for item in data.get("inscriptions", [])]
    except (FileNotFoundError, json.JSONDecodeError, TypeError, KeyError):
        return []


def _save(inscriptions: list[FailureInscription], path: Path | None = None) -> None:
    path = path or collective_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"inscriptions": [asdict(i) for i in inscriptions[-MAX_INSCRIPTIONS:]]}, indent=2))
    except OSError:
        pass


def _age_days(timestamp_str: str) -> float:
    try:
        then = datetime.fromisoformat(timestamp_str)
        if then.tzinfo is None:
            then = then.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - then
        return delta.total_seconds() / 86400.0
    except (ValueError, TypeError, OverflowError):
        return DECAY_CUTOFF_DAYS + 1.0


def _decay(age_days: float) -> float:
    """Exponential decay: weight halves every DECAY_HALF_LIFE_DAYS days."""
    return math.exp(-age_days * math.log(2.0) / DECAY_HALF_LIFE_DAYS)


def prior_scar(path: Path | None = None) -> float:
    """
    Compute a prior scar adjustment from collective failure history.

    Returns a value in [0, MAX_PRIOR_SCAR] that is added to a new
    session's initial scar encoding inherited damage from recent failures.
    Older failures contribute less weight (exponential decay).
    """
    inscriptions = _load(path)
    if not inscriptions:
        return 0.0

    total_weight = 0.0
    for inscription in inscriptions:
        age = _age_days(inscription.timestamp)
        if age > DECAY_CUTOFF_DAYS:
            continue
        mean_final = (inscription.final_lambda + inscription.final_gamma + inscription.final_theta) / 3.0
        severity = max(0.0, 1.0 - mean_final)
        total_weight += _decay(age) * severity

    return min(MAX_PRIOR_SCAR, total_weight * 0.03)


def inscribe_collapse(
    session_id: str,
    final_lambda: float,
    final_gamma: float,
    final_theta: float,
    final_scar: float,
    failure_reason: str,
    task: str = "",
    path: Path | None = None,
) -> None:
    """
    Write a failure inscription to the collective memory.

    Called when any session ends in COLLAPSED state. The inscription
    carries the final constraint values so future prior_scar() calls
    can weight severity by how badly the session collapsed.
    """
    keywords = [word.lower() for word in task.split() if len(word) > 4][:10]
    inscription = FailureInscription(
        session_id=session_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        final_lambda=round(final_lambda, 4),
        final_gamma=round(final_gamma, 4),
        final_theta=round(final_theta, 4),
        final_scar=round(final_scar, 4),
        failure_reason=failure_reason[:200],
        task_keywords=keywords,
    )
    inscriptions = _load(path)
    inscriptions.append(inscription)
    _save(inscriptions, path)


def collective_stats(path: Path | None = None) -> dict[str, object]:
    """Summary of collective memory for dashboard display."""
    inscriptions = _load(path)
    if not inscriptions:
        return {"total": 0, "recent_7d": 0, "prior_scar": 0.0}
    recent = sum(1 for i in inscriptions if _age_days(i.timestamp) <= 7.0)
    return {
        "total": len(inscriptions),
        "recent_7d": recent,
        "prior_scar": round(prior_scar(path), 4),
        "oldest": min(inscriptions, key=lambda i: _age_days(i.timestamp), default=None) and None,
    }
