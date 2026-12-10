let researchAnchors: [ResearchAnchor] = [
  ResearchAnchor(
    id: "long-horizon-reliability",
    title: "Long-horizon reliability",
    mechanism: "Path diagnosis, reliability signals, and event-level failure attribution.",
    citation: "Beyond pass@1; Long-Horizon Task Mirage",
    url: "https://arxiv.org/abs/2603.29231",
    category: "Reliability"
  ),
  ResearchAnchor(
    id: "runtime-governance",
    title: "Runtime governance",
    mechanism: "Policy checks, capability admission, execution monitoring, rollback hooks, and human override outside the model loop.",
    citation: "Harnessing Embodied Agents: Runtime Governance",
    url: "https://arxiv.org/abs/2604.07833",
    category: "Governance"
  ),
  ResearchAnchor(
    id: "brokered-tools",
    title: "Brokered MCP tools",
    mechanism: "Declared schemas, typed errors, sandboxing, budgets, output validation, and audit logs around every plugin call.",
    citation: "MCP tools spec; MCP production gaps; MCP security analysis",
    url: "https://modelcontextprotocol.io/specification/2025-06-18/server/tools",
    category: "Tools"
  ),
  ResearchAnchor(
    id: "memory-security",
    title: "Audited memory",
    mechanism: "Provenance, confidence, taint, quarantine, and approval gates for durable memories.",
    citation: "AgentPoison; A-MemGuard",
    url: "https://arxiv.org/abs/2407.12784",
    category: "Memory"
  ),
  ResearchAnchor(
    id: "practical-evals",
    title: "Practical evals",
    mechanism: "Deterministic gauntlets and trend-ready metrics that can later align with coding and terminal benchmarks.",
    citation: "SWE-bench; Terminal-Bench",
    url: "https://www.swebench.com/",
    category: "Evals"
  )
]
