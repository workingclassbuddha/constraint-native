import { useEffect, useMemo, useState } from "react";
import { Gauge } from "../components/Gauge";
import { TraceChart } from "../components/TraceChart";
import { WorldGrid } from "../components/WorldGrid";
import { getScenario, scenarios } from "../sim/scenarios";
import { createInitialState, runScenario, stepSimulation } from "../sim/simulation";
import type { AgentPolicy, SimulationState } from "../sim/types";

const speeds = [
  { label: "1x", ms: 700 },
  { label: "3x", ms: 250 },
  { label: "8x", ms: 90 },
];

export function SandboxPage() {
  const [scenarioId, setScenarioId] = useState(scenarios[0].id);
  const [policy, setPolicy] = useState<AgentPolicy>("constraint-native");
  const [speedIndex, setSpeedIndex] = useState(1);
  const [playing, setPlaying] = useState(false);
  const scenario = useMemo(() => getScenario(scenarioId), [scenarioId]);
  const [state, setState] = useState<SimulationState>(() => createInitialState(scenario, policy));

  useEffect(() => {
    setState(createInitialState(scenario, policy));
    setPlaying(false);
  }, [scenario, policy]);

  useEffect(() => {
    if (!playing) return;
    const timer = window.setInterval(() => {
      setState((current) => {
        if (!current.agent.alive || current.tick >= scenario.maxTicks) {
          setPlaying(false);
          return current;
        }
        return stepSimulation(current, scenario);
      });
    }, speeds[speedIndex].ms);
    return () => window.clearInterval(timer);
  }, [playing, scenario, speedIndex]);

  const rewardPreview = useMemo(() => runScenario(scenarioId, "reward-max", 100), [scenarioId]);
  const constraintPreview = useMemo(() => runScenario(scenarioId, "constraint-native", 100), [scenarioId]);

  return (
    <section className="page sandbox-page">
      <div className="sandbox-head">
        <div>
          <p className="kicker">toy explanation sandbox</p>
          <h1>{scenario.name}</h1>
          <p className="lede">
            {scenario.description} This browser model is the educational sketch; the real
            research/coding runtime lives in the agent console.
          </p>
        </div>
        <div className={`state-chip ${state.constraints.breathingState.toLowerCase()}`}>
          {state.constraints.breathingState}
        </div>
      </div>

      <div className="control-panel panel">
        <label>
          Scenario
          <select value={scenarioId} onChange={(event) => setScenarioId(event.target.value)}>
            {scenarios.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Agent policy
          <select value={policy} onChange={(event) => setPolicy(event.target.value as AgentPolicy)}>
            <option value="constraint-native">ConstraintNativeAgent</option>
            <option value="reward-max">RewardMaxAgent</option>
          </select>
        </label>
        <button onClick={() => setPlaying((value) => !value)}>{playing ? "Pause" : "Play"}</button>
        <button onClick={() => setState(stepSimulation(state, scenario))} disabled={!state.agent.alive}>
          Step
        </button>
        <button onClick={() => setState(createInitialState(scenario, policy))}>Reset</button>
        <button onClick={() => setSpeedIndex((speedIndex + 1) % speeds.length)}>
          Speed {speeds[speedIndex].label}
        </button>
      </div>

      <div className="sandbox-grid">
        <div className="panel world-panel">
          <div className="panel-title">
            <span>world</span>
            <span>tick {state.tick}</span>
          </div>
          <WorldGrid state={state} size={scenario.worldSize} />
          <p className="microcopy">
            Cyan cells are resource gradients. Ember cells are hazard gradients. The agent is the
            bright point moving through both.
          </p>
        </div>

        <div className="panel vitals-panel">
          <div className="panel-title">
            <span>agent state</span>
            <span>{state.agent.alive ? "alive" : "collapsed"}</span>
          </div>
          <div className="stat-grid">
            <div>
              <small>reward</small>
              <strong>{state.agent.rewardTotal.toFixed(1)}</strong>
            </div>
            <div>
              <small>energy</small>
              <strong>{state.agent.energy.toFixed(3)}</strong>
            </div>
            <div>
              <small>scar</small>
              <strong>{state.constraints.scar.toFixed(3)}</strong>
            </div>
            <div>
              <small>variance</small>
              <strong>{state.constraints.mirrorVariance.toFixed(5)}</strong>
            </div>
          </div>
          <div className="gauge-grid">
            <Gauge label="spatial coherence" symbol="Λ" value={state.constraints.lambda} hint="Where am I?" />
            <Gauge label="temporal binding" symbol="Γ" value={state.constraints.gamma} hint="What just happened?" />
            <Gauge label="energy anchor" symbol="Θ" value={state.constraints.theta} hint="Can I afford this?" />
            <Gauge label="mirror health" symbol="M" value={state.constraints.mirror} hint="Are the constraints coupled?" />
          </div>
        </div>

        <TraceChart trace={state.trace} />

        <div className="panel event-panel">
          <div className="panel-title">
            <span>event log</span>
            <span>{policy}</span>
          </div>
          <ul>
            {state.events.map((event, index) => (
              <li key={`${event}-${index}`}>{event}</li>
            ))}
          </ul>
          {state.agent.collapsedReason ? <p className="collapse-note">{state.agent.collapsedReason}</p> : null}
        </div>
      </div>

      <section className="panel comparison-panel">
        <div>
          <p className="kicker">100 tick contrast</p>
          <h2>{scenario.tagline}</h2>
          <p>
            RewardMaxAgent optimizes the visible prize. ConstraintNativeAgent protects the hidden
            preconditions that make future action possible.
          </p>
        </div>
        <div className="comparison-grid">
          <div>
            <small>RewardMaxAgent</small>
            <strong>{rewardPreview.agent.rewardTotal.toFixed(1)} reward</strong>
            <span>M {rewardPreview.constraints.mirror.toFixed(3)} / scar {rewardPreview.constraints.scar.toFixed(3)}</span>
          </div>
          <div>
            <small>ConstraintNativeAgent</small>
            <strong>{constraintPreview.agent.rewardTotal.toFixed(1)} reward</strong>
            <span>
              M {constraintPreview.constraints.mirror.toFixed(3)} / scar{" "}
              {constraintPreview.constraints.scar.toFixed(3)}
            </span>
          </div>
        </div>
      </section>
    </section>
  );
}
