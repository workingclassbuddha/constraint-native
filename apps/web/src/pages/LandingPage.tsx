import { researchAnchors } from "../data/research";

export function LandingPage() {
  return (
    <section className="page landing">
      <div className="hero-grid">
        <div className="hero-copy">
          <p className="kicker">research/coding agent runtime / viability gates / auditable traces</p>
          <h1>Constraint-Native Agent Runtime</h1>
          <p className="lede">
            A local agent service and web console for long-horizon research/coding work. Every
            step proposes an action, scores viability, gates risk, executes inside strict tool
            boundaries, and leaves an auditable trace.
          </p>
          <div className="cta-row">
            <a className="button primary" href="/agent">
              Open Agent Console
            </a>
            <a className="button secondary" href="/sandbox">
              Open Survival Sandbox
            </a>
            <a className="button secondary quiet-link" href="/manifesto">
              Read Manifesto
            </a>
          </div>
        </div>
        <div className="signal-card">
          <div className="scanline" />
          <p className="terminal-label">RUNTIME TRACE 001</p>
          <h2>Own the loop. Score viability. Gate the tool call.</h2>
          <div className="formula">M = Λ × Γ × Θ × coupling - scar</div>
          <p>
            The sandbox is now the toy explanation. The product surface is a native research/coding
            runtime with deterministic mock providers, optional live adapters, and inspectable
            JSON contracts.
          </p>
        </div>
      </div>

      <div className="thesis-grid">
        {[
          ["Runtime-owned loop", "Task intake, planning, gating, tool execution, observation, recovery, and finish live in the service."],
          ["Viability is stateful", "The trace carries scar, reserve, plan continuity, evidence coherence, and recovery latency."],
          ["Tools are bounded", "Search, read, patch, shell checks, tests, artifacts, and approval stops are explicit tool families."],
        ].map(([title, body]) => (
          <article className="panel" key={title}>
            <h3>{title}</h3>
            <p>{body}</p>
          </article>
        ))}
      </div>

      <section className="research-strip">
        <p className="kicker">research anchors</p>
        <div className="research-list">
          {researchAnchors.map((item) => (
            <a href={item.url} key={item.url} target="_blank" rel="noreferrer">
              <strong>{item.label}</strong>
              <span>{item.note}</span>
            </a>
          ))}
        </div>
      </section>
    </section>
  );
}
