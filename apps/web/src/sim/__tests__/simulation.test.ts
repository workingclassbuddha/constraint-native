import { describe, expect, it } from "vitest";
import { classifyBreathing, computeConstraints } from "../constraints";
import { getScenario } from "../scenarios";
import { createInitialState, runScenario, stepSimulation } from "../simulation";

describe("constraint model", () => {
  it("bounds constraints and collapses mirror when a core constraint approaches zero", () => {
    const healthy = computeConstraints({
      lambda: 0.7,
      gamma: 0.68,
      theta: 0.72,
      scar: 0,
      mirrorHistory: [0.4, 0.45, 0.5],
    });
    expect(healthy.lambda).toBeGreaterThanOrEqual(0);
    expect(healthy.gamma).toBeLessThanOrEqual(1);
    expect(healthy.mirror).toBeGreaterThan(0.2);

    const collapsed = computeConstraints({
      lambda: 0.01,
      gamma: 0.9,
      theta: 0.9,
      scar: 0,
      mirrorHistory: [],
    });
    expect(collapsed.mirror).toBeLessThan(0.01);
    expect(collapsed.breathingState).toBe("COLLAPSED");
  });

  it("classifies frozen, breathing, chaotic, and collapsed regimes", () => {
    expect(classifyBreathing(0.55, 0.0004, 0.55)).toBe("FROZEN");
    expect(classifyBreathing(0.55, 0.005, 0.55)).toBe("BREATHING");
    expect(classifyBreathing(0.55, 0.02, 0.55)).toBe("CHAOTIC");
    expect(classifyBreathing(0.01, 0.005, 0.01)).toBe("COLLAPSED");
  });

  it("increases scar only under low mirror plus low energy, and recovery actions can soften it", () => {
    const scenario = getScenario("scar-recovery");
    let state = createInitialState(scenario, "reward-max");
    const initialScar = state.raw.scar;
    state = stepSimulation(state, scenario, "forage");
    expect(state.raw.scar).toBeGreaterThan(initialScar);

    const safeScenario = getScenario("abundance-trap");
    let safeState = createInitialState(safeScenario, "constraint-native");
    const safeScar = safeState.raw.scar;
    safeState = stepSimulation(safeState, safeScenario, "rest");
    expect(safeState.raw.scar).toBe(safeScar);

    let recovering = createInitialState(scenario, "constraint-native");
    for (let index = 0; index < 40; index += 1) {
      recovering = stepSimulation(recovering, scenario, "rest");
    }
    expect(recovering.raw.scar).toBeLessThan(initialScar);
  });
});

describe("deterministic scenarios", () => {
  it("is deterministic for a fixed scenario and policy", () => {
    const first = runScenario("interruption-storm", "constraint-native", 100);
    const second = runScenario("interruption-storm", "constraint-native", 100);
    expect(first.trace).toEqual(second.trace);
  });

  it("shows reward maximization earning more early reward with higher collapse risk in Abundance Trap", () => {
    const reward = runScenario("abundance-trap", "reward-max", 80);
    const constraint = runScenario("abundance-trap", "constraint-native", 80);
    expect(reward.agent.rewardTotal).toBeGreaterThan(constraint.agent.rewardTotal);
    expect(reward.constraints.mirror).toBeLessThan(constraint.constraints.mirror);
  });

  it("lets constraint-native behavior recover better in Scar Recovery", () => {
    const reward = runScenario("scar-recovery", "reward-max", 160);
    const constraint = runScenario("scar-recovery", "constraint-native", 160);
    expect(constraint.constraints.mirror).toBeGreaterThan(reward.constraints.mirror);
    expect(constraint.raw.scar).toBeLessThan(reward.raw.scar);
    expect(constraint.agent.alive).toBe(true);
  });
});
