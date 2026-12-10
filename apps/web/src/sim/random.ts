export function clamp(value: number, min = 0, max = 1) {
  return Math.min(max, Math.max(min, value));
}

export function variance(values: number[]) {
  if (values.length === 0) return 0;
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  return values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length;
}

export function deterministicNoise(seed: number, tick: number, salt: number) {
  const raw = Math.sin(seed * 12.9898 + tick * 78.233 + salt * 37.719) * 43758.5453;
  return raw - Math.floor(raw);
}
