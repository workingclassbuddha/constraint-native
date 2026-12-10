import type { SimulationState } from "../sim/types";

interface WorldGridProps {
  state: SimulationState;
  size: number;
}

export function WorldGrid({ state, size }: WorldGridProps) {
  return (
    <div className="world-grid" style={{ gridTemplateColumns: `repeat(${size}, 1fr)` }}>
      {state.world.map((cell) => {
        const agentHere = cell.x === state.agent.position.x && cell.y === state.agent.position.y;
        const intensity = Math.max(cell.resource, cell.hazard);
        const className = cell.hazard > cell.resource ? "cell hazard" : "cell resource";
        return (
          <div
            className={`${className} ${agentHere ? "agent-here" : ""}`}
            key={`${cell.x}-${cell.y}`}
            style={{ opacity: 0.35 + intensity * 0.65 }}
            title={`resource ${cell.resource.toFixed(2)} / hazard ${cell.hazard.toFixed(2)}`}
          >
            {agentHere ? "●" : ""}
          </div>
        );
      })}
    </div>
  );
}
