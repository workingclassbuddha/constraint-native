import type { TracePoint } from "../sim/types";

interface TraceChartProps {
  trace: TracePoint[];
}

const lines = [
  { key: "mirror", label: "M", color: "var(--gold)" },
  { key: "lambda", label: "Λ", color: "var(--cyan)" },
  { key: "gamma", label: "Γ", color: "var(--violet)" },
  { key: "theta", label: "Θ", color: "var(--ember)" },
] as const;

function points(trace: TracePoint[], key: (typeof lines)[number]["key"]) {
  if (trace.length < 2) return "";
  return trace
    .map((point, index) => {
      const x = (index / Math.max(1, trace.length - 1)) * 100;
      const y = 100 - point[key] * 92 - 4;
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(" ");
}

export function TraceChart({ trace }: TraceChartProps) {
  return (
    <div className="panel chart-panel">
      <div className="panel-title">
        <span>constraint trace</span>
        <span>{trace.length} ticks</span>
      </div>
      <svg className="trace-chart" viewBox="0 0 100 100" preserveAspectRatio="none">
        <line x1="0" y1="65" x2="100" y2="65" className="chart-rule" />
        <line x1="0" y1="35" x2="100" y2="35" className="chart-rule" />
        {lines.map((line) => (
          <polyline
            key={line.key}
            points={points(trace, line.key)}
            fill="none"
            stroke={line.color}
            strokeWidth="1.4"
            vectorEffect="non-scaling-stroke"
          />
        ))}
      </svg>
      <div className="legend">
        {lines.map((line) => (
          <span key={line.key}>
            <i style={{ background: line.color }} />
            {line.label}
          </span>
        ))}
      </div>
    </div>
  );
}
