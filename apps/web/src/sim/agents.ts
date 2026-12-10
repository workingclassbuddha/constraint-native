import type { AgentAction, ScenarioConfig, SimulationState } from "./types";

function recentCount(state: SimulationState, action: AgentAction) {
  return state.actionHistory.slice(-8).filter((item) => item === action).length;
}

export function chooseRewardAction(state: SimulationState, scenario: ScenarioConfig): AgentAction {
  if (!state.agent.alive) return "withdraw";
  if (state.raw.theta < 0.1 || state.agent.energy < 0.1) return "rest";
  const forageBias = scenario.resourceDensity + recentCount(state, "forage") * 0.08;
  if (forageBias > 0.28) return "forage";
  return "explore";
}

export function chooseConstraintAction(state: SimulationState, scenario: ScenarioConfig): AgentAction {
  if (!state.agent.alive) return "withdraw";
  const { lambda, gamma, theta, mirror, mirrorVariance, scar } = state.constraints;

  if (theta < 0.38 || state.agent.energy < 0.34) return "rest";
  if (scar > 0.16 && mirror < 0.32) return state.tick % 2 === 0 ? "withdraw" : "rest";
  if (gamma < 0.5 || mirrorVariance > 0.012) return "bind";
  if (lambda < 0.5) return "orient";
  if (mirrorVariance < 0.003 && mirror > 0.34) return state.tick % 3 === 0 ? "explore" : "orient";
  if (scenario.resourceDensity > 0.5 && theta > 0.64 && lambda > 0.58 && gamma > 0.58) return "forage";
  return state.tick % 4 === 0 ? "explore" : "bind";
}
