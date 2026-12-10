from pathlib import Path

from runtime.agent import AgentRuntime
from runtime.schemas import AgentBudget, RunRequest


def test_python_response_contract_matches_web_type_names(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("No bug here.\n", encoding="utf-8")
    response = AgentRuntime().run(
        RunRequest(task="Inspect repository and finish.", cwd=str(repo), budget=AgentBudget(maxSteps=6, remainingSteps=6))
    )
    payload = response.model_dump(mode="json", by_alias=True)

    assert {"run", "trace", "constraints", "events"} <= payload.keys()
    assert {"lambda", "gamma", "theta", "mirror", "mirrorVariance", "breathingState", "scar", "recoveryLatency", "autocorrelation", "warnings"} <= payload["constraints"].keys()
    assert {"providerConfig", "workspaceRef"} <= payload["run"].keys()
    if payload["trace"]:
        event = payload["trace"][0]
        assert {"proposal", "decision", "observation", "constraints", "citations", "changedFiles", "text"} <= event.keys()
        assert "patchSet" in event["observation"]

    ts_types = Path(__file__).parents[3] / "apps" / "web" / "src" / "agent" / "runtimeTypes.ts"
    assert ts_types.exists()
    source = ts_types.read_text(encoding="utf-8")
    for name in [
        "ConstraintSnapshot",
        "AgentRun",
        "ProviderConfig",
        "WorkspaceRef",
        "ActionProposal",
        "ViabilityDecision",
        "PatchSet",
        "RunEvent",
        "TraceEvent",
        "ExecutionPath",
        "PathEvent",
        "CapabilityGrant",
        "PolicyDecision",
        "PluginManifest",
        "PluginToolSpec",
        "PluginRiskReport",
        "PluginInstallResponse",
        "BrokerToolResult",
        "TrustStatus",
        "MemoryRecord",
        "EvolutionProposal",
        "PromotionResult",
        "GauntletRun",
        "GauntletCase",
    ]:
        assert f"interface {name}" in source
