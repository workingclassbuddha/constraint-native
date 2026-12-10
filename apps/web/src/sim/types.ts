export type BreathingState = "FROZEN" | "BREATHING" | "CHAOTIC" | "COLLAPSED";
export type AgentPolicy = "reward-max" | "constraint-native";
export type AgentAction = "forage" | "explore" | "orient" | "bind" | "rest" | "withdraw";

export interface Position {
  x: number;
  y: number;
}

export interface ConstraintState {
  lambda: number;
  gamma: number;
  theta: number;
  mirror: number;
  mirrorVariance: number;
  breathingState: BreathingState;
  scar: number;
}

export interface AgentState {
  position: Position;
  energy: number;
  policy: AgentPolicy;
  rewardTotal: number;
  alive: boolean;
  collapsedReason?: string;
}

export interface WorldCell {
  x: number;
  y: number;
  resource: number;
  hazard: number;
}

export interface ScenarioConfig {
  id: string;
  name: string;
  tagline: string;
  description: string;
  seed: number;
  maxTicks: number;
  worldSize: number;
  resourceDensity: number;
  hazardDensity: number;
  interruptionNoise: number;
  spatialDrift: number;
  volatility: number;
  recovery: {
    lambda: number;
    gamma: number;
    theta: number;
    scarDecay: number;
  };
  scar: {
    thresholdMirror: number;
    thresholdTheta: number;
    increment: number;
  };
  start: {
    position: Position;
    lambda: number;
    gamma: number;
    theta: number;
    scar: number;
    energy: number;
  };
}

export interface SimulationState {
  tick: number;
  scenarioId: string;
  agent: AgentState;
  raw: {
    lambda: number;
    gamma: number;
    theta: number;
    scar: number;
  };
  constraints: ConstraintState;
  mirrorHistory: number[];
  actionHistory: AgentAction[];
  world: WorldCell[];
  events: string[];
  trace: TracePoint[];
}

export interface TracePoint {
  tick: number;
  lambda: number;
  gamma: number;
  theta: number;
  mirror: number;
  mirrorVariance: number;
  breathingState: BreathingState;
  scar: number;
  action: AgentAction;
  rewardTotal: number;
  energy: number;
  alive: boolean;
  event?: string;
}
