from runtime.agent import AgentRuntime
from runtime.constraints import ConstraintEngine
from runtime.providers import AgentMemory
from runtime.schemas import ActionKind, ActionProposal, GateDecision


def test_risky_shell_command_blocks_before_execution():
    runtime = AgentRuntime()
    constraints = ConstraintEngine().initial_snapshot()
    proposal = ActionProposal(
        kind=ActionKind.TEST,
        intent="dangerous shell",
        target="shell",
        params={"command": "rm -rf ."},
        expectedGain=0.1,
        expectedCost=0.2,
    )

    decision = runtime.decide(proposal, constraints, AgentMemory())
    assert decision.decision == GateDecision.BLOCK
    assert decision.recoveryAction == ActionKind.ASK_HUMAN


def test_patch_before_context_defers_into_bind():
    runtime = AgentRuntime()
    constraints = ConstraintEngine().initial_snapshot()
    proposal = ActionProposal(
        kind=ActionKind.PATCH,
        intent="write too early",
        target="calculator.py",
        params={"path": "calculator.py", "find": "a", "replace": "b"},
        expectedGain=0.2,
        expectedCost=0.14,
    )

    decision = runtime.decide(proposal, constraints, AgentMemory())
    assert decision.decision == GateDecision.DEFER
    assert decision.recoveryAction == ActionKind.BIND


def test_repeated_failures_trigger_recovery():
    runtime = AgentRuntime()
    constraints = ConstraintEngine().initial_snapshot()
    memory = AgentMemory()
    memory.__dict__["_recent_failures"] = [True, True]
    proposal = ActionProposal(
        kind=ActionKind.TEST,
        intent="retry after failures",
        target="pytest",
        params={"command": "python -m pytest"},
        expectedGain=0.1,
        expectedCost=0.1,
    )

    decision = runtime.decide(proposal, constraints, memory)
    assert decision.decision == GateDecision.RECOVER
    assert decision.recoveryAction == ActionKind.WITHDRAW


def test_low_reserve_prevents_high_cost_action():
    runtime = AgentRuntime()
    engine = ConstraintEngine()
    constraints = engine.initial_snapshot().model_copy(update={"theta": 0.2})
    proposal = ActionProposal(
        kind=ActionKind.PATCH,
        intent="patch while depleted",
        target="calculator.py",
        params={"path": "calculator.py", "find": "a", "replace": "b"},
        expectedGain=0.2,
        expectedCost=0.2,
    )
    memory = AgentMemory(read_files={"calculator.py": "return a - b"})

    decision = runtime.decide(proposal, constraints, memory)
    assert decision.decision == GateDecision.RECOVER
    assert decision.recoveryAction == ActionKind.REST


def test_broad_unified_diff_requires_approval(tmp_path):
    target = tmp_path / "many.py"
    target.write_text("\n".join(f"value_{index} = {index}" for index in range(260)) + "\n", encoding="utf-8")
    diff = "\n".join(
        [
            "--- a/many.py",
            "+++ b/many.py",
            "@@ -1,1 +1,260 @@",
            "-value_0 = 0",
            *[f"+value_{index} = {index + 1}" for index in range(260)],
        ]
    )
    runtime = AgentRuntime()
    constraints = ConstraintEngine().initial_snapshot()
    proposal = ActionProposal(
        kind=ActionKind.PATCH,
        intent="large patch",
        target="many.py",
        params={"unifiedDiff": diff},
        expectedGain=0.2,
        expectedCost=0.2,
        riskTags=["write"],
    )
    memory = AgentMemory(read_files={"many.py": target.read_text(encoding="utf-8")})

    decision = runtime.decide(proposal, constraints, memory, cwd=str(tmp_path))
    assert decision.decision == GateDecision.ASK_HUMAN
