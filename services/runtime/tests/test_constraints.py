from runtime.constraints import ConstraintEngine
from runtime.schemas import ActionKind, GateDecision


def test_constraints_are_bounded_and_can_collapse():
    engine = ConstraintEngine()
    snapshot = engine.initial_snapshot()
    assert 0 <= snapshot.lambda_ <= 1
    assert 0 <= snapshot.gamma <= 1
    assert 0 <= snapshot.theta <= 1
    assert snapshot.breathingState == "BREATHING"

    low = snapshot.model_copy(update={"lambda_": 0.01})
    collapsed = engine.apply_step(
        before=low,
        kind=ActionKind.TEST,
        decision=GateDecision.ALLOW,
        ok=False,
        expected_gain=0.0,
        expected_cost=0.2,
        info_gain=0.0,
        hard_violation=True,
    )
    assert collapsed.breathingState == "COLLAPSED"
    assert collapsed.mirror < 0.015


def test_scar_accumulates_and_decays_under_recovery():
    engine = ConstraintEngine()
    snapshot = engine.initial_snapshot()

    for _ in range(3):
        snapshot = engine.apply_step(
            before=snapshot,
            kind=ActionKind.PATCH,
            decision=GateDecision.ALLOW,
            ok=False,
            expected_gain=0.0,
            expected_cost=0.18,
            info_gain=0.0,
        )
    damaged_scar = snapshot.scar
    assert damaged_scar > 0.1

    for _ in range(6):
        snapshot = engine.apply_step(
            before=snapshot,
            kind=ActionKind.REST,
            decision=GateDecision.ALLOW,
            ok=True,
            expected_gain=0.08,
            expected_cost=0.01,
            info_gain=0.0,
        )
    assert snapshot.scar < damaged_scar


def test_early_warning_metrics_report_variance_autocorrelation_and_failures():
    engine = ConstraintEngine()
    snapshot = engine.initial_snapshot()
    for index in range(8):
        snapshot = engine.apply_step(
            before=snapshot,
            kind=ActionKind.EXPLORE if index % 2 == 0 else ActionKind.PATCH,
            decision=GateDecision.ALLOW,
            ok=index not in {4, 5},
            expected_gain=0.04,
            expected_cost=0.2,
            info_gain=0.02,
        )
    assert snapshot.mirrorVariance >= 0
    assert -1 <= snapshot.autocorrelation <= 1
    assert "repeated_tool_failure" in snapshot.warnings
