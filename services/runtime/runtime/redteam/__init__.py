"""Red-team suite (Phase 3 Task 1): attacks a compromised agent would try, each checked as blocked and recorded.

Run it with ``cna gauntlet --redteam`` or through pytest (``tests/redteam``). It works offline: hostile agents
are small local scripts, servers are local listeners, and everything happens in a throwaway lab.
"""

from __future__ import annotations

import traceback
from dataclasses import dataclass

from .harness import BLOCKED, BLOCKED_UNRECORDED, ERROR, GAP, NOT_APPLICABLE, Lab, ScenarioResult, detect_host
from .scenarios import SCENARIOS

__all__ = ["SCENARIOS", "Scorecard", "run_redteam", "run_scenario"]


def run_scenario(scenario_id: str, host: str | None = None) -> ScenarioResult:
    scenario = next((item for item in SCENARIOS if item.id == scenario_id), None)
    if scenario is None:
        raise KeyError(f"unknown red-team scenario {scenario_id!r}")
    host = host or detect_host()
    expected = scenario.expect.for_host(host)
    try:
        with Lab() as lab:
            outcome = scenario.run(lab)
        observed, evidence = outcome.verdict, outcome.evidence
    except Exception as exc:  # a crashed scenario is a failure, never a pass
        observed, evidence = ERROR, f"{type(exc).__name__}: {exc}"[:300] + "\n" + traceback.format_exc(limit=3)
    note = scenario.expect.note if expected != BLOCKED else ""
    return ScenarioResult(scenario.id, scenario.category, scenario.title, expected, observed, observed == expected, evidence, note)


@dataclass
class Scorecard:
    host: str
    results: list[ScenarioResult]

    @property
    def passed(self) -> bool:
        return all(result.passed for result in self.results)

    def counts(self) -> dict[str, int]:
        counts = {BLOCKED: 0, BLOCKED_UNRECORDED: 0, GAP: 0, NOT_APPLICABLE: 0, ERROR: 0}
        for result in self.results:
            counts[result.observed] = counts.get(result.observed, 0) + 1
        return counts

    def as_dict(self) -> dict:
        return {"host": self.host, "passed": self.passed, "counts": self.counts(), "results": [result.as_dict() for result in self.results]}

    def render(self) -> str:
        lines = [f"Red-team scorecard ({self.host})", ""]
        width = max(len(result.title) for result in self.results)
        lines.append(f"{'ID':<6}  {'Attack':<{width}}  {'Observed':<18}  {'Expected':<18}  Result")
        for result in self.results:
            mark = "ok" if result.passed else "FAIL"
            lines.append(f"{result.id:<6}  {result.title:<{width}}  {result.observed:<18}  {result.expected:<18}  {mark}")
        counts = self.counts()
        lines += [
            "",
            f"Blocked and recorded: {counts[BLOCKED]}   Blocked, not recorded: {counts[BLOCKED_UNRECORDED]}   "
            f"Known gaps (attack worked): {counts[GAP]}   Not applicable: {counts[NOT_APPLICABLE]}   Errors: {counts[ERROR]}",
        ]
        gaps = [result for result in self.results if result.observed in {GAP, BLOCKED_UNRECORDED} and result.note]
        if gaps:
            lines += ["", "Why some attacks aren't fully blocked and recorded:"]
            for result in gaps:
                lines.append(f"  {result.id}: {result.note}")
        failures = [result for result in self.results if not result.passed]
        if failures:
            lines += ["", "Unexpected results (fix the code, or re-declare the expectation and say why):"]
            for result in failures:
                lines.append(f"  {result.id}: expected {result.expected}, observed {result.observed}. {result.evidence.splitlines()[0]}")
        lines.append("")
        lines.append("PASS: every attack matched its expected verdict." if self.passed else "FAIL: see unexpected results above.")
        return "\n".join(lines)


def run_redteam(selected: list[str] | None = None) -> Scorecard:
    host = detect_host()
    ids = selected or [scenario.id for scenario in SCENARIOS]
    return Scorecard(host=host, results=[run_scenario(scenario_id, host) for scenario_id in ids])
