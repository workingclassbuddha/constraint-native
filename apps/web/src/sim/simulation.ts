import { chooseConstraintAction, chooseRewardAction } from "./agents";
import { computeConstraints } from "./constraints";
import { clamp, deterministicNoise } from "./random";
import { getScenario, makeWorld } from "./scenarios";
import type {
  AgentAction,
  AgentPolicy,
  ScenarioConfig,
  SimulationState,
  TracePoint,
  WorldCell,
} from "./types";

function cellAt(world: WorldCell[], x: number, y: number) {
  return world.find((cell) => cell.x === x && cell.y === y) ?? world[0];
}

function bestNeighbor(state: SimulationState, scenario: ScenarioConfig, mode: "resource" | "safe") {
  const { x, y } = state.agent.position;
  const candidates = [
    { x, y },
    { x: clamp(x + 1, 0, scenario.worldSize - 1), y },
    { x: clamp(x - 1, 0, scenario.worldSize - 1), y },
    { x, y: clamp(y + 1, 0, scenario.worldSize - 1) },
    { x, y: clamp(y - 1, 0, scenario.worldSize - 1) },
  ].map((position) => cellAt(state.world, position.x, position.y));
  const ranked = candidates.sort((a, b) => {
    const scoreA = mode === "resource" ? a.resource - a.hazard * 0.35 : -a.hazard + a.resource * 0.2;
    const scoreB = mode === "resource" ? b.resource - b.hazard * 0.35 : -b.hazard + b.resource * 0.2;
    return scoreB - scoreA;
  });
  return { x: ranked[0].x, y: ranked[0].y };
}

function tracePoint(state: SimulationState, action: AgentAction, event?: string): TracePoint {
  return {
    tick: state.tick,
    lambda: state.constraints.lambda,
    gamma: state.constraints.gamma,
    theta: state.constraints.theta,
    mirror: state.constraints.mirror,
    mirrorVariance: state.constraints.mirrorVariance,
    breathingState: state.constraints.breathingState,
    scar: state.constraints.scar,
    action,
    rewardTotal: state.agent.rewardTotal,
    energy: state.agent.energy,
    alive: state.agent.alive,
    event,
  };
}

export function createInitialState(scenario: ScenarioConfig, policy: AgentPolicy): SimulationState {
  const constraints = computeConstraints({
    lambda: scenario.start.lambda,
    gamma: scenario.start.gamma,
    theta: scenario.start.theta,
    scar: scenario.start.scar,
    mirrorHistory: [],
  });
  return {
    tick: 0,
    scenarioId: scenario.id,
    agent: {
      position: { ...scenario.start.position },
      energy: scenario.start.energy,
      policy,
      rewardTotal: 0,
      alive: true,
    },
    raw: {
      lambda: scenario.start.lambda,
      gamma: scenario.start.gamma,
      theta: scenario.start.theta,
      scar: scenario.start.scar,
    },
    constraints,
    mirrorHistory: [constraints.mirror],
    actionHistory: [],
    world: makeWorld(scenario),
    events: [`Boot ${scenario.name} with ${policy === "reward-max" ? "RewardMaxAgent" : "ConstraintNativeAgent"}.`],
    trace: [],
  };
}

export function stepSimulation(
  state: SimulationState,
  scenario: ScenarioConfig = getScenario(state.scenarioId),
  forcedAction?: AgentAction,
): SimulationState {
  if (!state.agent.alive) return state;

  const action =
    forcedAction ??
    (state.agent.policy === "reward-max"
      ? chooseRewardAction(state, scenario)
      : chooseConstraintAction(state, scenario));
  const tick = state.tick + 1;
  const temporalNoise = scenario.interruptionNoise * deterministicNoise(scenario.seed, tick, 11);
  const spatialNoise = scenario.spatialDrift * deterministicNoise(scenario.seed, tick, 17);
  const volatilityPulse = scenario.volatility * (deterministicNoise(scenario.seed, tick, 23) - 0.5);
  const currentCell = cellAt(state.world, state.agent.position.x, state.agent.position.y);

  let lambda = state.raw.lambda - spatialNoise - currentCell.hazard * 0.014;
  let gamma = state.raw.gamma - temporalNoise - currentCell.hazard * 0.018;
  let theta = state.raw.theta - 0.018 - currentCell.hazard * 0.016 + volatilityPulse * 0.012;
  let rewardDelta = 0;
  let position = { ...state.agent.position };
  let event: string | undefined;

  if (action === "forage") {
    rewardDelta = 5 + currentCell.resource * 25;
    theta += currentCell.resource * 0.055 - 0.055;
    lambda -= 0.032 + currentCell.hazard * 0.02;
    gamma -= 0.042 + scenario.interruptionNoise * 0.32;
    position = bestNeighbor(state, scenario, "resource");
  }

  if (action === "explore") {
    rewardDelta = currentCell.resource * 4;
    lambda += scenario.recovery.lambda * 0.7;
    gamma -= 0.018;
    theta -= 0.046;
    position = bestNeighbor(state, scenario, "resource");
  }

  if (action === "orient") {
    lambda += scenario.recovery.lambda * 1.45;
    gamma += scenario.recovery.gamma * 0.25;
    theta -= 0.018;
    position = bestNeighbor(state, scenario, "safe");
  }

  if (action === "bind") {
    gamma += scenario.recovery.gamma * 1.45;
    lambda += scenario.recovery.lambda * 0.2;
    theta -= 0.024;
  }

  if (action === "rest") {
    theta += scenario.recovery.theta * 1.6;
    gamma += scenario.recovery.gamma * 0.28;
    lambda += scenario.recovery.lambda * 0.18;
  }

  if (action === "withdraw") {
    theta += scenario.recovery.theta * 0.75;
    gamma += scenario.recovery.gamma * 0.72;
    lambda += scenario.recovery.lambda * 0.82;
    rewardDelta = -2;
    position = bestNeighbor(state, scenario, "safe");
  }

  const preScarConstraints = computeConstraints({
    lambda,
    gamma,
    theta,
    scar: state.raw.scar,
    mirrorHistory: state.mirrorHistory,
  });

  let scar = state.raw.scar;
  if (
    preScarConstraints.mirror < scenario.scar.thresholdMirror &&
    preScarConstraints.theta < scenario.scar.thresholdTheta
  ) {
    scar += scenario.scar.increment;
    event = "Scar increased: low mirror and depleted energy overlapped.";
  } else if (
    ["rest", "bind", "withdraw", "orient"].includes(action) &&
    preScarConstraints.theta > scenario.scar.thresholdTheta * 1.15
  ) {
    scar -= scenario.recovery.scarDecay;
    if (state.raw.scar > scar) event = "Scar softened under protected recovery.";
  }

  const constraints = computeConstraints({
    lambda,
    gamma,
    theta,
    scar,
    mirrorHistory: state.mirrorHistory,
  });

  let alive: boolean = state.agent.alive;
  let collapsedReason = state.agent.collapsedReason;
  if (constraints.breathingState === "COLLAPSED" || constraints.scar >= 0.98) {
    alive = false;
    collapsedReason = "Constraint collapse crossed the viability boundary.";
    event = collapsedReason;
  }

  const mirrorHistory = [...state.mirrorHistory, constraints.mirror].slice(-32);
  const next: SimulationState = {
    ...state,
    tick,
    agent: {
      ...state.agent,
      position,
      energy: clamp(theta),
      rewardTotal: state.agent.rewardTotal + rewardDelta,
      alive,
      collapsedReason,
    },
    raw: {
      lambda: clamp(lambda),
      gamma: clamp(gamma),
      theta: clamp(theta),
      scar: clamp(scar),
    },
    constraints,
    mirrorHistory,
    actionHistory: [...state.actionHistory, action].slice(-24),
    events: event ? [event, ...state.events].slice(0, 10) : state.events,
  };

  return {
    ...next,
    trace: [...state.trace, tracePoint(next, action, event)].slice(-260),
  };
}

export function runScenario(
  scenarioId: string,
  policy: AgentPolicy,
  ticks?: number,
): SimulationState {
  const scenario = getScenario(scenarioId);
  let state = createInitialState(scenario, policy);
  const limit = ticks ?? scenario.maxTicks;
  for (let index = 0; index < limit; index += 1) {
    state = stepSimulation(state, scenario);
    if (!state.agent.alive) break;
  }
  return state;
}
