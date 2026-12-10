# Research Map

Constraint-Native Agent Runtime borrows operating metaphors and engineering constraints from several research areas. It is not a faithful active-inference implementation, not a biological model, and not a clinical or therapeutic system. The runtime uses these fields as design inspiration for auditable research/coding agents whose actions are gated by viability before tools execute.

## Homeostasis, Active Inference, and Allostasis

- [Homeostatic reinforcement learning for integrating reward collection and physiological stability](https://elifesciences.org/articles/04811) motivates the core distinction between scalar reward and preservation of the conditions that make future action possible.
- [Active Inference, homeostatic regulation and adaptive behavioural control](https://pmc.ncbi.nlm.nih.gov/articles/PMC4779150/) frames action as regulation around preferred states. This runtime borrows the idea of preferred viable bands, but does not implement full generative-model inference.
- [pymdp: A Python library for active inference in discrete state spaces](https://joss.theoj.org/papers/10.21105/joss.04098) is a concrete active-inference substrate. This version deliberately keeps the loop transparent and runtime-owned rather than importing active-inference machinery.
- [Ambient smart environments: affordances, allostasis, and wellbeing](https://link.springer.com/article/10.1007/s11229-024-04679-9) informs the allostatic framing: the environment and tooling can shape the action space before failure, not only react after failure.

## Viability and Safe Control

- [A Survey of Safe Reinforcement Learning and Constrained MDPs](https://arxiv.org/abs/2505.17342) anchors the idea that constraints should be first-class rather than folded into reward after the fact.
- [Safe Exploration in Model-based Reinforcement Learning using Control Barrier Functions](https://arxiv.org/abs/2104.08171) motivates pre-action safety checks that preserve admissible state.
- [Enforcing Hard Constraints with Soft Barriers](https://arxiv.org/abs/2209.15090) informs the use of soft projected constraint scores before hard failure.
- [Safety-Critical Reinforcement Learning with Viability-Based Action Shielding](https://arxiv.org/abs/2602.03968) maps most directly to the runtime gate: if a proposed action projects outside viability, shield it into recovery, human review, or block.

## Warning Signals

- [Early-warning signals for critical transitions](https://www.nature.com/articles/nature08227) motivates tracking variance, autocorrelation, and delayed recovery before collapse.
- Existing PLOS early-warning work, including [Early Warning Signals for Critical Transitions: A Generalized Modeling Approach](https://journals.plos.org/ploscompbiol/article?id=10.1371/journal.pcbi.1002360), supports keeping these metrics visible and testable rather than burying them in prose.

## Reliability, Governance, and Observability

- [Beyond pass@1: A Reliability Science Framework for Long-Horizon LLM Agents](https://arxiv.org/abs/2603.29231) supports measuring reliability as a long-horizon property rather than a one-shot outcome.
- [The Long-Horizon Task Mirage?](https://arxiv.org/abs/2604.11978) motivates step-level diagnosis of where the loop breaks.
- [Harnessing Embodied Agents: Runtime Governance for Policy-Constrained Execution](https://arxiv.org/abs/2604.07833) supports moving governance into the runtime boundary around tool execution.
- [AI Agent Observability - Evolving Standards and Best Practices](https://opentelemetry.io/blog/2025/ai-agent-observability/) motivates trace-first interfaces that can later map to OpenTelemetry conventions.
- [NIST AI RMF Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) anchors the public-ready risk language: traceability, measurement, risk identification, and governance.
- [Building effective agents](https://www.anthropic.com/engineering/building-effective-agents) informs the product choice to keep the runtime simple, composable, and explicit instead of hiding the loop inside a large framework.

## Runtime Mapping

- `Λ` means evidence/world-model coherence. In this product it rises when the agent orients through source search and source-grounded observations; it falls after failed tools, risky writes, or weak evidence.
- `Γ` means temporal/plan continuity. It rises when the agent binds to concrete files, keeps the objective stable, and verifies; it falls during repeated failures or plan thrash.
- `Θ` means budget/context/tool reserve. It falls under high-cost actions such as patching and testing; it recovers through `rest` and low-cost recovery.
- `M` means coupled health from constraints plus verification feedback. It is a runtime health signal, not a claim about consciousness or subjective state.
- `scar` means persistent damage from repeated low-mirror, low-reserve states. It decays under protected recovery and accumulates under repeated failures.

## Non-Claims

- No clinical, therapeutic, wellbeing, or diagnostic claims.
- No claim of biological fidelity.
- No claim that the current loop is full active inference.
- No claim that viability gates prove safety. They are inspectable engineering controls that make failure modes visible and testable.

