from pathlib import Path
from shutil import copytree

from runtime.agent import AgentRuntime
from runtime.schemas import AgentBudget, ProviderConfig, RunRequest


def test_mock_agent_patches_fixture_recovers_and_finishes(tmp_path: Path):
    fixture = Path(__file__).parent / "fixtures" / "buggy_repo"
    repo = tmp_path / "buggy_repo"
    copytree(fixture, repo)

    response = AgentRuntime().run(
        RunRequest(
            task="Fix the calculator bug and recover from one induced verification failure.",
            cwd=str(repo),
            budget=AgentBudget(maxSteps=16, remainingSteps=16),
        )
    )

    assert response.run.status == "COMPLETED"
    worktree = Path(response.run.cwd)
    assert response.run.workspaceRef
    assert response.run.workspaceRef.isolated is True
    assert (worktree / "calculator.py").read_text(encoding="utf-8").strip().endswith("return a + b")
    assert (repo / "calculator.py").read_text(encoding="utf-8").strip().endswith("return a - b")
    assert any(event.proposal.kind == "withdraw" for event in response.trace)
    assert any(event.proposal.kind == "test" and not event.observation.ok for event in response.trace)
    assert any(event.proposal.kind == "test" and event.observation.ok for event in response.trace)
    assert response.run.artifacts

    for event in response.trace:
        assert event.proposal
        assert event.decision
        assert event.observation
        assert event.constraints


def test_live_provider_missing_config_fails_with_clear_event(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("CNA_OPENAI_MODEL", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("demo\n", encoding="utf-8")

    response = AgentRuntime().run(
        RunRequest(
            task="Inspect the repo.",
            cwd=str(repo),
            provider="openai",
            providerConfig=ProviderConfig(provider="openai", live=True),
            budget=AgentBudget(maxSteps=2, remainingSteps=2),
        )
    )

    assert response.run.status == "FAILED"
    assert any("CNA_OPENAI_MODEL is required" in event.message for event in response.events)
