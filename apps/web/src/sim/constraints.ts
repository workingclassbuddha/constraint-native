import type { BreathingState, ConstraintState } from "./types";
import { clamp, variance } from "./random";

export function classifyBreathing(
  mirror: number,
  mirrorVariance: number,
  minimumConstraint = mirror,
): BreathingState {
  if (minimumConstraint < 0.04 || mirror < 0.015) return "COLLAPSED";
  if (mirrorVariance > 0.015) return "CHAOTIC";
  if (mirror >= 0.35 && mirrorVariance >= 0.003 && mirrorVariance <= 0.01) {
    return "BREATHING";
  }
  return "FROZEN";
}

export function computeConstraints(input: {
  lambda: number;
  gamma: number;
  theta: number;
  scar: number;
  mirrorHistory?: number[];
}): ConstraintState {
  const lambda = clamp(input.lambda);
  const gamma = clamp(input.gamma);
  const theta = clamp(input.theta);
  const scar = clamp(input.scar);
  const values = [lambda, gamma, theta];
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  const spread = Math.sqrt(variance(values));
  const coefficientOfVariation = mean > 0 ? spread / mean : 1;
  const coupling = clamp(1 - coefficientOfVariation);
  const scarPenalty = clamp(1 - scar * 0.65);
  const mirror = clamp(lambda * gamma * theta * coupling * scarPenalty);
  const history = [...(input.mirrorHistory ?? []), mirror].slice(-32);
  const mirrorVariance = variance(history);
  const minimumConstraint = Math.min(lambda, gamma, theta);
  const breathingState = classifyBreathing(mirror, mirrorVariance, minimumConstraint);

  return {
    lambda,
    gamma,
    theta,
    mirror,
    mirrorVariance,
    breathingState,
    scar,
  };
}
