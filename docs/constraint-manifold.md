# Constraint Manifold (research notes)

> Speculative research direction. The runtime implements a small, read-only subset of these ideas; none of it is a security boundary.

## The Problem with Boxes

The original constraint engine asks: *are all four variables within their bounds?*

This is a box test in R^4. It works. But a box treats all points inside it as equivalent — a run with Λ=0.72 is "as safe" as one with Λ=0.27. The engine learns nothing from the topology of how the agent got there.

The constraint manifold asks a different question: *how far is the agent from the natural equilibrium, accounting for the curvature of the space near dangerous regions?*

---

## Constraint Space as Riemannian Geometry

In the manifold model, the viable region is a gravitational attractor basin — a neighborhood of minimal potential energy on a curved 6-dimensional surface. The six coordinates are:

| Variable | Symbol | Meaning |
|----------|--------|---------|
| Evidence coherence | Λ | World-model accuracy |
| Plan continuity | Γ | Goal tracking across steps |
| Resource reserve | Θ | Budget, context, tool capacity |
| Persistent damage | scar | Accumulated failure history |
| **Ontological coherence** | **Ψ** | **Do actions serve the stated goal?** |
| **Temporal depth** | **Ω** | **How accurately does the agent predict outcomes?** |

The metric tensor at each point is warped near boundaries: a point at Λ=0.05 is geometrically *much* farther from safety than its Euclidean distance suggests. This is the Riemannian analog of a log-barrier in optimization — the engine intrinsically treats proximity to collapse as a large distance.

---

## Two New Variables

### Ψ — Ontological Coherence

Ψ measures whether the agent's actions serve its stated objective.

High Ψ: the agent is actively pursuing its goal through diverse, productive actions.
Low Ψ: the agent is executing actions but has drifted — it is running without understanding why.

When Ψ < 0.28 and the agent is still executing, it enters the **DREAMING** state: behaviorally active, but goal-incoherent. Like a sleepwalker. The recovery action is **ALIGN** — a forced reconciliation of current actions with the original objective before execution continues.

This is not a consciousness claim. Ψ is an engineering signal. It rises when action sequences are diverse and productive; it falls when the agent cycles through the same moves without goal-directed progress. It makes a previously invisible failure mode — "the agent is doing things that don't help" — visible and recoverable before it reaches COLLAPSED.

### Ω — Temporal Depth

Ω measures the agent's predictive accuracy over time.

Each step, the engine compares `expected_gain` (what the agent thought would happen) against `info_gain` (what actually happened). When predictions are consistently accurate, Ω rises. When the agent is consistently wrong about outcomes, Ω falls.

High Ω: the agent has an accurate model of its own action consequences. It can plan further ahead.
Low Ω: the agent is flying blind. Recovery should prioritize conservative, low-surprise actions.

In the language of active inference: Ω tracks epistemic accuracy, not just epistemic state.

---

## New Breathing States

### DREAMING
- Trigger: Ψ < 0.28 and not already FROZEN/CHAOTIC/COLLAPSED
- Meaning: active but goal-incoherent
- Recovery: ALIGN (forced objective reconciliation)
- Risk: the agent will keep running and generating outputs that don't serve the task. Left undetected, this looks like normal execution.

### TRANSCENDENT
- Trigger: Λ, Γ, Θ ≥ 0.75 AND Ψ ≥ 0.70 AND Ω ≥ 0.60 AND scar < 0.15
- Meaning: all systems aligned at peak performance
- Recovery: none needed
- Significance: rare but real. An agent that reaches TRANSCENDENT has earned the right to take on more complex tasks.

### RESONANT (reserved)
- Planned for multi-agent coordination
- Trigger: two or more agents sharing constraint topology within ε
- Meaning: agents are operating in alignment, not at cross-purposes
- Will require collective constraint negotiation protocol

---

## New Action: ALIGN

ALIGN is the Ψ recovery action. When an agent enters DREAMING, ALIGN is forced before any further execution.

What ALIGN does:
- Forces the agent to re-read its original objective
- Reconciles the current action with the goal context
- Restores Ψ +0.13 per successful ALIGN
- Small Λ boost (+0.03) from re-anchoring evidence to goal
- Costs Θ (focus has a resource price)

The ALIGN tool maps to `align_objective` in the tool registry — a lightweight read of the original task that re-establishes the purpose before the next action.

---

## Civilizational Scar — Collective Memory

When any session ends in COLLAPSED state, its failure inscription is written to `~/.cna/collective.json`. Every future session reads this on startup and adjusts its initial scar accordingly.

The prior scar:
- Decays exponentially (half-life: 7 days)
- Scales by severity (how badly did the collapsed session end?)
- Is bounded at 0.15 (nudge, not domination)
- Persists across projects and sessions

This is the civilizational dimension: individual failures become warnings that protect all future agents. A burst of collapses in one day propagates as a systemic caution signal that fades as the collective recovers.

In this framing, you cannot act as if history doesn't exist. It is written into your viable region before you begin.

---

## Constraint Potential and Geodesic Distance

Every ConstraintSnapshot now carries three manifold enrichment fields:

| Field | Meaning | Range |
|-------|---------|-------|
| `geodesicDistance` | Distance from viable attractor on the curved manifold | [0, ∞) |
| `constraintPotential` | Scalar potential energy (low = safe, high = near collapse) | [0, ∞) |
| `manifoldMirror` | Geometric mirror: exp(-0.6 * excess potential) | [0, 1] |

These are read-only enrichment signals. They do not replace the algebraic `mirror` field — that field continues to drive all existing gate thresholds. The manifold fields provide additional signals for dashboards, proofs, and future gate logic.

The `manifoldMirror` is particularly interesting: unlike the algebraic mirror, it is continuous and smooth near the collapse boundary. It approaches 0 exponentially as the agent nears any collapse surface, making it a better long-range warning signal for observability dashboards.

---

## Recovery Priority

The manifold engine can compute a recovery priority gradient: given the current constraint point, which variable most urgently needs recovery?

```python
from manifold import recovery_priority, from_snapshot

priorities = recovery_priority(from_snapshot(constraints))
# {"lambda": 2.3, "gamma": 0.8, "theta": 5.1, "scar": 1.2, "psi": 0.3, "omega": 0.1}
# → theta is most urgent; REST is the right recovery action
```

This makes recovery action selection principled rather than hardcoded. Future versions of the gate logic will use this gradient to pick the optimal recovery action rather than applying fixed rules.

---

## Non-Claims

- No claim that DREAMING is literally dreaming, or that TRANSCENDENT is literally transcendent.
- No claim that Ψ or Ω measure consciousness, intelligence, or intent.
- No claim that the manifold model is a mathematically faithful Riemannian manifold (the metric approximation is first-order).
- No claim that civilizational scar makes a system "wise" — it makes it cautious after recent collective failures.

These are engineering controls. They make previously invisible failure modes visible and testable. That is their value.

---

## Relationship to the Original Research Map

The original research map cites active inference, homeostatic RL, control barrier functions, and early-warning signals. The manifold extension deepens each of these:

- **Active inference**: Ψ tracks the fidelity of the agent's action-perception loop against its goals. Low Ψ = high free energy from goal-action mismatch.
- **Homeostatic RL**: the viable attractor is now explicitly geometric — a point in a curved space rather than a flat band.
- **Control barrier functions**: the log-barrier metric implements a smooth CBF implicitly in the constraint topology.
- **Early-warning signals**: `geodesicDistance` increasing while `mirror` is stable is a leading indicator of approaching collapse — exactly what the statistical early-warning literature describes as critical slowing at a distance.
