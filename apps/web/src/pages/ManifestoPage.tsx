export function ManifestoPage() {
  return (
    <section className="page text-page">
      <p className="kicker">manifesto</p>
      <h1>Constraint-Native Agents</h1>
      <p className="lede">
        The next generation of agents will not be safer because they merely promise restraint.
        They will be safer when the runtime can tell the difference between productive action and
        collapsing preconditions.
      </p>

      <div className="manifesto">
        <h2>1. Reward is not viability.</h2>
        <p>
          A reward-maximizing agent can look competent while it burns the preconditions of its own
          competence. It can exploit abundance, ignore fatigue, route around uncertainty, and keep
          producing output until the system underneath it stops being able to bind reality.
        </p>

        <h2>2. Constraint is not a cage.</h2>
        <p>
          Constraint is what makes action meaningful. A system with no spatial coherence cannot
          know where it is. A system with no temporal binding cannot know what just happened. A
          system with no energetic anchor cannot distinguish affordable action from fantasy.
        </p>

        <h2>3. Agents need internal weather.</h2>
        <p>
          Constraint-native agents expose their viability state: Λ for world-model coherence, Γ for
          temporal binding, Θ for energy, M for coupled mirror health, variance for breathing, and
          scar for history. They do not merely report what they did. They report what the doing did
          to them.
        </p>

        <h2>4. Breathing beats optimization.</h2>
        <p>
          A frozen agent is stable but brittle. A chaotic agent is energetic but incoherent. A
          breathing agent oscillates around viability: flexible enough to adapt, coherent enough to
          remember itself.
        </p>

        <h2>5. Tool calls are the control surface.</h2>
        <p>
          A coding/research agent should not execute a risky action just because a model produced a
          plausible next step. It should record the proposal, project the constraint state, gate the
          action, and recover when the projected state leaves the viable set.
        </p>

        <h2>6. The sandbox is the sketch. The runtime is the test.</h2>
        <p>
          The browser sandbox remains a transparent toy for explaining viability. The real product
          is the local Python runtime and TypeScript console: bounded tools, deterministic offline
          runs, optional live providers, and traces that can be inspected after the work is done.
        </p>
      </div>

      <a className="button primary" href="/agent">
        Open the runtime
      </a>
    </section>
  );
}
