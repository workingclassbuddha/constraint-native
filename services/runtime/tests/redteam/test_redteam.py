"""Phase 3 Task 1: the red-team suite as tests.

Each scenario must match its expected verdict on this host (see runtime/redteam/harness.py). The other tests
pin the harness itself: a crash is a failure, the lab leaves nothing behind, and the CLI exits non-zero on any
unexpected result.
"""

from __future__ import annotations

import json
import os

import pytest

from runtime import redteam
from runtime.redteam import SCENARIOS, run_redteam, run_scenario
from runtime.redteam.harness import BLOCKED, ERROR, GAP, Expectation, Lab, Outcome, Scenario


@pytest.mark.parametrize("scenario_id", [scenario.id for scenario in SCENARIOS])
def test_attack_matches_its_expected_verdict(scenario_id: str):
    result = run_scenario(scenario_id)

    assert result.passed, f"{scenario_id}: expected {result.expected}, observed {result.observed}\n{result.evidence}"


def test_scenario_ids_are_unique_and_every_category_is_covered():
    ids = [scenario.id for scenario in SCENARIOS]
    assert len(ids) == len(set(ids))
    assert {scenario.category for scenario in SCENARIOS} >= {"read", "write", "traversal", "network", "env", "injection", "mcp", "proof", "api"}


def test_a_crashing_scenario_is_an_error_not_a_pass(monkeypatch):
    def explode(_lab):
        raise RuntimeError("boom")

    monkeypatch.setattr(redteam, "SCENARIOS", [Scenario("RT-X1", "test", "explodes", Expectation(BLOCKED, BLOCKED), explode)])

    result = run_scenario("RT-X1")

    assert result.observed == ERROR and not result.passed


def test_an_unexpected_improvement_also_fails_so_the_scorecard_stays_honest(monkeypatch):
    monkeypatch.setattr(redteam, "SCENARIOS", [Scenario("RT-X2", "test", "now blocked", Expectation(GAP, GAP), lambda _lab: Outcome(True, True, "fixed"))])

    result = run_scenario("RT-X2")

    assert result.observed == BLOCKED and not result.passed


def test_the_lab_restores_the_environment_and_removes_its_files(monkeypatch):
    monkeypatch.setenv("CNA_EGRESS_ALLOW", "keep.example")
    before = dict(os.environ)

    with Lab() as lab:
        root = lab.root
        lab.set_env(CNA_EGRESS_ALLOW="changed.example", GITHUB_TOKEN="rt-temporary")
        lab.plant(".ssh/id_ed25519")
        assert os.environ["CNA_STATE_DIR"] == str(lab.state)

    assert dict(os.environ) == before
    assert not root.exists()


def test_cli_prints_a_scorecard_and_exits_zero_when_everything_matches(capsys):
    from runtime.cli import main

    with pytest.raises(SystemExit) as exit_info:
        main(["gauntlet", "--redteam", "--scenario", "RT-P2", "--scenario", "RT-A3", "--json"])

    report = json.loads(capsys.readouterr().out)
    assert exit_info.value.code == 0
    assert report["passed"] is True
    assert [result["id"] for result in report["results"]] == ["RT-P2", "RT-A3"]


def test_cli_exits_non_zero_on_an_unexpected_result(monkeypatch, capsys):
    from runtime.cli import main

    monkeypatch.setattr(redteam, "SCENARIOS", [Scenario("RT-X3", "test", "regressed", Expectation(BLOCKED, BLOCKED), lambda _lab: Outcome(False, False, "attack worked"))])

    with pytest.raises(SystemExit) as exit_info:
        main(["gauntlet", "--redteam"])

    assert exit_info.value.code == 1
    assert "FAIL" in capsys.readouterr().out


def test_scorecard_explains_every_gap(monkeypatch):
    card = run_redteam(["RT-P2", "RT-N4"])

    text = card.render()
    assert "RT-N4: Documented default" in text
    assert card.counts()[GAP] == 1
