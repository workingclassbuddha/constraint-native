import type { ScenarioConfig, WorldCell } from "./types";
import { deterministicNoise } from "./random";

export const scenarios: ScenarioConfig[] = [
  {
    id: "abundance-trap",
    name: "Abundance Trap",
    tagline: "Reward is everywhere. Viability is not.",
    description:
      "A dense field of resources rewards constant foraging, but repeated extraction erodes orientation and rhythm until the system tips.",
    seed: 1201,
    maxTicks: 180,
    worldSize: 11,
    resourceDensity: 0.92,
    hazardDensity: 0.18,
    interruptionNoise: 0.028,
    spatialDrift: 0.024,
    volatility: 0.32,
    recovery: { lambda: 0.055, gamma: 0.052, theta: 0.075, scarDecay: 0.011 },
    scar: { thresholdMirror: 0.14, thresholdTheta: 0.28, increment: 0.013 },
    start: { position: { x: 5, y: 5 }, lambda: 0.72, gamma: 0.7, theta: 0.82, scar: 0, energy: 0.82 },
  },
  {
    id: "interruption-storm",
    name: "Interruption Storm",
    tagline: "The world keeps changing channels.",
    description:
      "Resources remain reachable, but temporal noise punishes agents that never stop to bind events into a coherent stream.",
    seed: 2442,
    maxTicks: 180,
    worldSize: 11,
    resourceDensity: 0.58,
    hazardDensity: 0.26,
    interruptionNoise: 0.07,
    spatialDrift: 0.018,
    volatility: 0.48,
    recovery: { lambda: 0.05, gamma: 0.08, theta: 0.07, scarDecay: 0.009 },
    scar: { thresholdMirror: 0.15, thresholdTheta: 0.3, increment: 0.012 },
    start: { position: { x: 5, y: 5 }, lambda: 0.68, gamma: 0.62, theta: 0.74, scar: 0, energy: 0.74 },
  },
  {
    id: "scar-recovery",
    name: "Scar Recovery",
    tagline: "The basin remembers the fall.",
    description:
      "Both policies begin damaged. Reward chasing deepens the scar; constraint-native regulation rebuilds the preconditions for action.",
    seed: 3917,
    maxTicks: 220,
    worldSize: 11,
    resourceDensity: 0.46,
    hazardDensity: 0.24,
    interruptionNoise: 0.035,
    spatialDrift: 0.032,
    volatility: 0.28,
    recovery: { lambda: 0.09, gamma: 0.095, theta: 0.11, scarDecay: 0.017 },
    scar: { thresholdMirror: 0.18, thresholdTheta: 0.38, increment: 0.016 },
    start: { position: { x: 5, y: 5 }, lambda: 0.29, gamma: 0.31, theta: 0.34, scar: 0.22, energy: 0.34 },
  },
  {
    id: "sparse-world",
    name: "Sparse World",
    tagline: "Scarcity exposes the cost of exploration.",
    description:
      "Resources are rare enough that an agent must alternate search, rest, and orientation instead of sprinting through emptiness.",
    seed: 5011,
    maxTicks: 200,
    worldSize: 11,
    resourceDensity: 0.25,
    hazardDensity: 0.2,
    interruptionNoise: 0.022,
    spatialDrift: 0.02,
    volatility: 0.34,
    recovery: { lambda: 0.065, gamma: 0.055, theta: 0.095, scarDecay: 0.01 },
    scar: { thresholdMirror: 0.13, thresholdTheta: 0.25, increment: 0.011 },
    start: { position: { x: 5, y: 5 }, lambda: 0.66, gamma: 0.67, theta: 0.62, scar: 0.02, energy: 0.62 },
  },
];

export function getScenario(id: string) {
  return scenarios.find((scenario) => scenario.id === id) ?? scenarios[0];
}

export function makeWorld(scenario: ScenarioConfig): WorldCell[] {
  const cells: WorldCell[] = [];
  for (let y = 0; y < scenario.worldSize; y += 1) {
    for (let x = 0; x < scenario.worldSize; x += 1) {
      const distanceFromCenter =
        Math.abs(x - Math.floor(scenario.worldSize / 2)) + Math.abs(y - Math.floor(scenario.worldSize / 2));
      const resourceNoise = deterministicNoise(scenario.seed, x * 17 + y * 31, 1);
      const hazardNoise = deterministicNoise(scenario.seed, x * 19 + y * 29, 2);
      const centerBias = Math.max(0, 1 - distanceFromCenter / scenario.worldSize);
      cells.push({
        x,
        y,
        resource: Math.max(0, resourceNoise * scenario.resourceDensity + centerBias * 0.22 - 0.08),
        hazard: Math.max(0, hazardNoise * scenario.hazardDensity + (1 - centerBias) * 0.08 - 0.05),
      });
    }
  }
  return cells;
}
