interface GaugeProps {
  label: string;
  symbol: string;
  value: number;
  hint: string;
}

export function Gauge({ label, symbol, value, hint }: GaugeProps) {
  const pct = Math.round(value * 100);
  return (
    <div className="gauge">
      <div className="gauge-head">
        <span className="symbol">{symbol}</span>
        <span>{label}</span>
      </div>
      <div className="gauge-value">{value.toFixed(3)}</div>
      <div className="meter" aria-label={`${label}: ${pct}%`}>
        <span style={{ width: `${pct}%` }} />
      </div>
      <p>{hint}</p>
    </div>
  );
}
