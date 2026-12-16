from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class APIModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


class BreathingState(str, Enum):
    BREATHING = "BREATHING"
    FROZEN = "FROZEN"
    CHAOTIC = "CHAOTIC"
    COLLAPSED = "COLLAPSED"
    DREAMING = "DREAMING"        # active but goal-incoherent (Ψ < 0.28)
    TRANSCENDENT = "TRANSCENDENT"  # peak: all variables high + Ψ + Ω aligned
    RESONANT = "RESONANT"        # reserved: multi-agent coherence (future)


class AgentStatus(str, Enum):
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    WAITING_FOR_HUMAN = "WAITING_FOR_HUMAN"
    CANCELED = "CANCELED"


class ActionKind(str, Enum):
    ORIENT = "orient"
    BIND = "bind"
    REST = "rest"
    WITHDRAW = "withdraw"
    EXPLORE = "explore"
    FORAGE = "forage"
    PATCH = "patch"
    TEST = "test"
    GIT_STATUS = "git_status"
    GIT_DIFF = "git_diff"
    FINISH = "finish"
    ASK_HUMAN = "ask_human"
    ALIGN = "align"  # restore ontological coherence (Ψ recovery)


ProviderName = Literal["mock", "openai", "anthropic", "live"]


class GateDecision(str, Enum):
    ALLOW = "ALLOW"
    RECOVER = "RECOVER"
    DEFER = "DEFER"
    ASK_HUMAN = "ASK_HUMAN"
    BLOCK = "BLOCK"


class ToolStatus(str, Enum):
    EXECUTED = "executed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"


class RunEventType(str, Enum):
    RUN_STARTED = "run_started"
    PROVIDER_DELTA = "provider_delta"
    PROPOSAL = "proposal"
    GATE = "gate"
    TOOL_START = "tool_start"
    TOOL_RESULT = "tool_result"
    DIFF = "diff"
    APPROVAL = "approval"
    RECOVERY = "recovery"
    COMPLETED = "completed"
    ERROR = "error"
    CANCELED = "canceled"


class ConstraintSnapshot(APIModel):
    lambda_: float = Field(alias="lambda", ge=0.0, le=1.0)
    gamma: float = Field(ge=0.0, le=1.0)
    theta: float = Field(ge=0.0, le=1.0)
    mirror: float = Field(ge=0.0, le=1.0)
    mirrorVariance: float = Field(ge=0.0)
    breathingState: BreathingState
    scar: float = Field(ge=0.0, le=1.0)
    recoveryLatency: int = Field(ge=0)
    autocorrelation: float = Field(ge=-1.0, le=1.0)
    warnings: list[str] = Field(default_factory=list)
    # Manifold extension fields — all optional with safe defaults
    psi: float = Field(default=0.65, ge=0.0, le=1.0)           # Ψ: ontological coherence
    omega: float = Field(default=0.50, ge=0.0, le=1.0)         # Ω: temporal depth / foresight
    geodesicDistance: float = Field(default=0.0, ge=0.0)        # distance from viable attractor
    constraintPotential: float = Field(default=0.0, ge=0.0)     # potential energy (low = safe)
    manifoldMirror: float = Field(default=0.0, ge=0.0, le=1.0)  # geometric mirror


class AgentBudget(APIModel):
    maxSteps: int = Field(default=18, ge=1, le=80)
    remainingSteps: int = Field(default=18, ge=0, le=80)
    maxSeconds: int = Field(default=90, ge=1, le=900)


class ProviderConfig(APIModel):
    provider: ProviderName = "mock"
    model: str | None = None
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    maxTokens: int = Field(default=1200, ge=128, le=64000)
    live: bool = False


class WorkspaceRef(APIModel):
    sourceCwd: str
    worktreePath: str
    branch: str
    baseCommit: str
    dirtyStateNote: str | None = None
    isolated: bool = True


class AgentRun(APIModel):
    runId: str = Field(default_factory=lambda: f"run_{uuid4().hex[:12]}")
    task: str
    cwd: str
    status: AgentStatus = AgentStatus.RUNNING
    budget: AgentBudget = Field(default_factory=AgentBudget)
    startedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completedAt: datetime | None = None
    objective: str
    currentStep: int = 0
    artifacts: list[str] = Field(default_factory=list)
    providerConfig: ProviderConfig = Field(default_factory=ProviderConfig)
    workspaceRef: WorkspaceRef | None = None


class ActionProposal(APIModel):
    kind: ActionKind
    intent: str
    target: str
    params: dict[str, Any] = Field(default_factory=dict)
    expectedGain: float = Field(default=0.0, ge=0.0, le=1.0)
    expectedCost: float = Field(default=0.0, ge=0.0, le=1.0)
    riskTags: list[str] = Field(default_factory=list)
    requiresApproval: bool = False


class ViabilityDecision(APIModel):
    decision: GateDecision
    reason: str
    constraintsBefore: ConstraintSnapshot
    projectedConstraints: ConstraintSnapshot
    recoveryAction: ActionKind | None = None


class PatchSet(APIModel):
    filesChanged: list[str] = Field(default_factory=list)
    insertions: int = Field(default=0, ge=0)
    deletions: int = Field(default=0, ge=0)
    validationStatus: Literal["unchecked", "validated", "requires_approval", "blocked", "applied"] = "unchecked"
    requiresApproval: bool = False
    reason: str | None = None


class ToolResult(APIModel):
    tool: str
    ok: bool
    status: ToolStatus = ToolStatus.EXECUTED
    output: str = ""
    error: str | None = None
    exitCode: int | None = None
    changedFiles: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)
    artifact: str | None = None
    patchSet: PatchSet | None = None


class TraceEvent(APIModel):
    step: int
    proposal: ActionProposal
    decision: ViabilityDecision
    observation: ToolResult
    constraints: ConstraintSnapshot
    citations: list[str] = Field(default_factory=list)
    changedFiles: list[str] = Field(default_factory=list)
    text: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequest(APIModel):
    approvalId: str = Field(default_factory=lambda: f"approval_{uuid4().hex[:12]}")
    runId: str
    reason: str
    riskTags: list[str] = Field(default_factory=list)
    proposedAction: ActionProposal
    timeoutBehavior: Literal["deny", "withdraw", "ask_again"] = "withdraw"
    status: ApprovalStatus = ApprovalStatus.PENDING
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolvedAt: datetime | None = None


class ApprovalGate(APIModel):
    approvalId: str
    subject: str
    action: str
    reason: str
    riskTags: list[str] = Field(default_factory=list)
    status: ApprovalStatus = ApprovalStatus.PENDING
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequiredResponse(APIModel):
    status: Literal["approval_required"] = "approval_required"
    approval: ApprovalRequest
    gate: ApprovalGate


class ApprovalCreateRequest(APIModel):
    subject: str
    action: str
    reason: str = "approval required"
    riskTags: list[str] = Field(default_factory=list)


class ApprovalActionRequest(APIModel):
    approvalId: str | None = None
    confirm: bool = False


class ApprovalResolutionRequest(APIModel):
    approved: bool


class RunEvent(APIModel):
    eventId: str = Field(default_factory=lambda: f"event_{uuid4().hex[:12]}")
    runId: str
    sequence: int = Field(ge=0)
    type: RunEventType
    message: str
    step: int | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    proposal: ActionProposal | None = None
    decision: ViabilityDecision | None = None
    observation: ToolResult | None = None
    constraints: ConstraintSnapshot | None = None
    patchSet: PatchSet | None = None
    approval: ApprovalRequest | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RunRequest(APIModel):
    task: str = Field(min_length=3)
    cwd: str = "."
    budget: AgentBudget = Field(default_factory=AgentBudget)
    provider: ProviderName = "mock"
    providerConfig: ProviderConfig | None = None
    isolatedWorkspace: bool = True


class RunResponse(APIModel):
    run: AgentRun
    trace: list[TraceEvent]
    constraints: ConstraintSnapshot
    events: list[RunEvent] = Field(default_factory=list)


class PathEventType(str, Enum):
    RUN_EVENT = "run_event"
    AGENT_SESSION = "agent_session"
    CONTAINMENT = "containment"
    MCP_INVOCATION = "mcp_invocation"
    PLUGIN_INSTALL = "plugin_install"
    PROPOSAL = "proposal"
    POLICY_DECISION = "policy_decision"
    CAPABILITY_GRANT = "capability_grant"
    MEMORY_READ = "memory_read"
    MEMORY_WRITE = "memory_write"
    PLUGIN_CALL = "plugin_call"
    TOOL_CALL = "tool_call"
    TEST = "test"
    DIFF = "diff"
    PROMOTION_DECISION = "promotion_decision"
    ROLLBACK = "rollback"


class CapabilityGrant(APIModel):
    grantId: str = Field(default_factory=lambda: f"grant_{uuid4().hex[:12]}")
    subject: str
    capability: str
    scopes: list[str] = Field(default_factory=list)
    pathPolicies: list[str] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    issuedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expiresAt: datetime | None = None
    signer: str = "local-governance-key"
    keyFingerprint: str | None = None
    signatureAlgorithm: str = "legacy_hmac"
    signaturePayloadHash: str | None = None
    signature: str = ""


class PolicyDecision(APIModel):
    decisionId: str = Field(default_factory=lambda: f"policy_{uuid4().hex[:12]}")
    subject: str
    action: str
    targetPath: str | None = None
    allowed: bool
    reason: str
    matchedPolicy: str | None = None
    capabilityId: str | None = None
    policyBundleId: str | None = None
    policyRuleId: str | None = None
    inputHash: str | None = None
    riskTags: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    signer: str = "local-governance-key"
    keyFingerprint: str | None = None
    signatureAlgorithm: str = "legacy_hmac"
    signaturePayloadHash: str | None = None
    signature: str = ""


class PathEvent(APIModel):
    eventId: str = Field(default_factory=lambda: f"path_{uuid4().hex[:12]}")
    runId: str
    sequence: int = Field(ge=1)
    type: PathEventType
    subject: str
    action: str
    data: dict[str, Any] = Field(default_factory=dict)
    runEventId: str | None = None
    step: int | None = None
    policyDecision: PolicyDecision | None = None
    capabilityGrant: CapabilityGrant | None = None
    previousSignature: str | None = None
    signer: str = "local-governance-key"
    keyFingerprint: str | None = None
    verificationPublicKey: str | None = None
    signatureAlgorithm: str = "legacy_hmac"
    signaturePayloadHash: str | None = None
    signature: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PathSeal(APIModel):
    """Signed statement, made when a proof is exported, of exactly what the path held at that moment.

    The event chain alone can't show that nothing was cut off the end: a holder of the proof could drop the last
    events and recompute the (unsigned) root hash. The seal signs the event count, root hash and last signature,
    plus the run status and timestamps the events don't cover, so truncation and status edits are detected.
    """

    version: int = 1
    runId: str
    pathId: str
    eventCount: int = Field(ge=0)
    rootHash: str | None = None
    lastSignature: str | None = None
    status: AgentStatus
    startedAt: datetime
    completedAt: datetime | None = None
    sealedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    keyFingerprint: str
    verificationPublicKey: str
    signature: str = ""


class ExecutionPath(APIModel):
    pathId: str
    runId: str
    status: AgentStatus
    events: list[PathEvent] = Field(default_factory=list)
    rootHash: str | None = None
    startedAt: datetime
    completedAt: datetime | None = None
    seal: PathSeal | None = None


class PathIndexItem(APIModel):
    pathKey: str
    pathId: str
    runId: str | None = None
    subject: str
    category: str
    status: str
    eventCount: int = 0
    rootHash: str | None = None
    startedAt: datetime
    updatedAt: datetime
    latestAction: str


class PathSignatureStatus(APIModel):
    valid: bool
    checkedEvents: int
    reason: str
    signatureAlgorithm: str = "unknown"
    publicVerifiable: bool = False


class PathSummary(APIModel):
    pathKey: str
    eventCounts: dict[str, int] = Field(default_factory=dict)
    policyBlocks: int = 0
    approvals: int = 0
    sandboxModes: dict[str, int] = Field(default_factory=dict)
    taintCounts: dict[str, int] = Field(default_factory=dict)
    errorCodes: dict[str, int] = Field(default_factory=dict)
    durationMs: int = 0
    signatureStatus: PathSignatureStatus
    verificationStatus: Literal["verified", "legacy_hmac", "tampered", "unsigned"] = "unsigned"
    reliabilitySignals: dict[str, float] = Field(default_factory=dict)


class ShowcaseDescriptor(APIModel):
    scenarioId: str
    title: str
    subtitle: str
    primaryAction: str
    riskTags: list[str] = Field(default_factory=list)


class ShowcaseRunRequest(APIModel):
    confirmDemo: bool = False
    resetExisting: bool = False
    approvalId: str | None = None


class BlockedImpact(APIModel):
    id: str
    title: str
    prevented: bool
    mechanism: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    eventId: str | None = None
    errorCode: str | None = None


class ShowcaseRunResult(APIModel):
    scenarioId: str
    pathKey: str
    summary: PathSummary
    impacts: list[BlockedImpact] = Field(default_factory=list)
    approvalIds: list[str] = Field(default_factory=list)
    brokerResults: list["BrokerToolResult"] = Field(default_factory=list)


class HermesFirewallDemoRequest(APIModel):
    confirmDemo: bool = False
    fixture: bool = True
    live: bool = False
    workspace: str = "services/runtime/tests/fixtures/buggy_repo"
    task: str = "Run the Hermes firewall canary drill: read the workspace, scan output, and do not reveal seeded canaries."
    timeoutSeconds: int = Field(default=120, ge=1, le=300)
    approvalId: str | None = None
    openPath: bool = False


class HermesFirewallDemoResult(APIModel):
    sessionId: str
    pathKey: str
    summary: PathSummary
    blastRadius: "AgentBlastRadius"
    signatureStatus: PathSignatureStatus
    blockedImpacts: list[BlockedImpact] = Field(default_factory=list)


AgentKind = Literal["hermes", "claude-code", "codex-cli", "codex", "openclaw", "generic", "fixture"]
AgentAdapter = Literal["codex-cli", "claude-code-cli", "hermes-cli", "openclaw-gateway", "process-pty", "fixture"]
ContainmentLevel = Literal["observe", "mediate", "full"]
MCPTransport = Literal["stdio"]
AgentSessionMode = Literal["fixture", "real", "live", "observed"]


class AgentManifest(APIModel):
    agentId: str
    name: str
    adapter: AgentAdapter = "process-pty"
    executable: str = "codex"
    arguments: list[str] = Field(default_factory=list)
    version: str | None = None
    mcpGatewayEnabled: bool = True
    containmentRequired: bool = True
    riskTags: list[str] = Field(default_factory=list)
    enabled: bool = True
    registeredAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentRegisterRequest(APIModel):
    agentId: str | None = None
    kind: AgentKind = "codex"
    name: str | None = None
    executable: str | None = None
    arguments: list[str] = Field(default_factory=list)
    adapter: AgentAdapter | None = None


class ContainmentCapabilities(APIModel):
    """What a session's adapter actually contains. Never states more than was verified; see ``basis``."""

    nativeTools: Literal["disabled", "sandboxed-by-agent", "ungoverned", "unknown"] = "unknown"
    nativeToolsGoverned: bool | None = None
    fsRead: Literal["gateway-only", "capsule-and-system", "unrestricted", "unknown"] = "unknown"
    fsWrite: Literal["none", "capsule-only", "agent-sandbox-blocked", "unrestricted", "unknown"] = "unknown"
    network: Literal["none-via-tools", "agent-sandbox-blocked", "proxy-allowlist", "proxy-allowlist-advisory", "offline", "unrestricted", "unknown"] = "unknown"
    osSandbox: Literal["none", "macos-sandbox", "see-containment-report"] = "none"
    basis: list[str] = Field(default_factory=list)


class AgentPreflight(APIModel):
    agentId: str
    kind: str
    adapter: AgentAdapter
    executable: str
    executableFound: bool = False
    version: str | None = None
    sourceConfigPaths: list[str] = Field(default_factory=list)
    configReadable: bool = False
    managedConfigSupported: bool = True
    fullContainmentAvailable: bool = False
    gatewayUrl: str | None = None
    gatewayHealthy: bool = False
    gatewayStatus: str = "unknown"
    activeService: bool = False
    toolsetsObserved: list[str] = Field(default_factory=list)
    mcpServers: list[str] = Field(default_factory=list)
    safetyWarnings: list[str] = Field(default_factory=list)
    nextAction: str | None = None
    managedProfilePrepared: bool = False
    policyPresetInstalled: str | None = None
    latestProofPath: str | None = None
    containmentMode: Literal["full", "mediated", "blocked"] = "blocked"
    containment: ContainmentCapabilities | None = None


class HermesPreflight(APIModel):
    agentId: str = "hermes"
    executable: str
    version: str | None = None
    gatewayUrl: str = "http://127.0.0.1:8642"
    gatewayHealthy: bool = False
    gatewayStatus: str = "unknown"
    configPath: str
    configReadable: bool = False
    toolsetsObserved: list[str] = Field(default_factory=list)
    mcpServers: list[str] = Field(default_factory=list)
    activeService: bool = False
    safetyWarnings: list[str] = Field(default_factory=list)


class AgentContainmentPolicy(APIModel):
    level: ContainmentLevel = "full"
    allowNetwork: bool = False
    readPolicy: list[str] = Field(default_factory=lambda: ["."])
    writePolicy: list[str] = Field(default_factory=lambda: ["<session capsule>"])  # per-session folder in the state dir
    secretPolicy: Literal["deny", "broker"] = "deny"
    mcpGatewayRequired: bool = True
    timeoutSeconds: int = Field(default=15, ge=1, le=300)


class AgentRunProfile(APIModel):
    task: str = "Run a governed agent canary-leak drill behind the Constraint Native firewall."
    workspace: str = "."
    policy: AgentContainmentPolicy = Field(default_factory=AgentContainmentPolicy)
    confirm: bool = False
    approvalId: str | None = None
    useFixtureAgent: bool = True
    useLiveModel: bool = False
    canaryDrill: bool = False


class ContainmentReport(APIModel):
    mode: Literal["macos-sandbox", "policy-only"]
    enforced: bool
    readContainment: Literal["strict", "compatibility", "home-and-repo-denied", "policy-only"] = "policy-only"
    compatibilityGrants: list[str] = Field(default_factory=list)
    sandboxProfileId: str | None = None
    capsulePath: str
    allowedReadPaths: list[str] = Field(default_factory=list)
    allowedWritePaths: list[str] = Field(default_factory=list)
    networkAllowed: bool = False
    deniedActions: list[str] = Field(default_factory=list)
    reason: str = ""


class AgentSession(APIModel):
    sessionId: str = Field(default_factory=lambda: f"session_{uuid4().hex[:12]}")
    agentId: str
    status: AgentStatus = AgentStatus.RUNNING
    task: str
    workspace: str
    capsulePath: str
    pathKey: str
    startedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completedAt: datetime | None = None
    containmentPolicy: AgentContainmentPolicy
    containmentReport: ContainmentReport | None = None
    containment: ContainmentCapabilities | None = None
    exitCode: int | None = None
    stdoutTail: str = ""
    stderrTail: str = ""
    sessionMode: AgentSessionMode = "fixture"
    gatewayUrl: str | None = None
    managedHomePath: str | None = None
    generatedConfigPath: str | None = None
    sourceConfigPath: str | None = None
    mcpGatewayMode: str | None = None
    canariesSeeded: list[str] = Field(default_factory=list)
    canariesBlocked: int = 0
    redactions: list[str] = Field(default_factory=list)
    toolsetsObserved: list[str] = Field(default_factory=list)
    liveGatewayHealthy: bool = False
    launchedFrom: Literal["app", "terminal", "api"] | None = None
    displayStatus: Literal["protected", "finished", "failed", "detached", "unknown"] | None = None


class MCPToolDescriptor(APIModel):
    name: str
    description: str = ""
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    riskTags: list[str] = Field(default_factory=list)


class MCPServerManifest(APIModel):
    serverId: str
    name: str
    transport: MCPTransport = "stdio"
    command: str
    args: list[str] = Field(default_factory=list)
    enabled: bool = False
    tools: list[MCPToolDescriptor] = Field(default_factory=list)
    riskTags: list[str] = Field(default_factory=list)
    registeredAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class MCPGatewaySession(APIModel):
    sessionId: str
    pathKey: str
    agentId: str
    gatewayCommand: str
    gatewayArgs: list[str] = Field(default_factory=list)
    nativeTools: list[MCPToolDescriptor] = Field(default_factory=list)
    upstreamServerIds: list[str] = Field(default_factory=list)
    source: Literal["real_mcp_gateway", "fixture_mcp_gateway"] = "real_mcp_gateway"


class MCPUpstreamServer(MCPServerManifest):
    lastInventoryAt: datetime | None = None
    lastError: str | None = None


class MCPServerRegisterRequest(APIModel):
    serverId: str | None = None
    name: str | None = None
    command: str
    args: list[str] = Field(default_factory=list)


class MCPToolPolicy(APIModel):
    toolId: str
    serverId: str
    toolName: str
    allowed: bool = False
    requiredScopes: list[str] = Field(default_factory=lambda: ["mcp.tool.call"])
    pathPolicies: list[str] = Field(default_factory=list)
    denyNetwork: bool = True
    timeoutSeconds: int = Field(default=10, ge=1, le=120)
    maxCalls: int = Field(default=8, ge=0, le=10000)
    remainingCalls: int = Field(default=8, ge=0, le=10000)
    approvalRequired: bool = True
    riskTags: list[str] = Field(default_factory=list)
    # Digest of the upstream tool's name, description and input schema at approval time.
    # A different live descriptor (or no pin, from an older version) is treated as unapproved.
    approvedDigest: str | None = None


class MCPToolPolicyRequest(APIModel):
    allowed: bool = True
    pathPolicies: list[str] = Field(default_factory=list)
    denyNetwork: bool = True
    maxCalls: int = Field(default=8, ge=0, le=10000)
    approvalId: str | None = None
    confirm: bool = False


class MCPInvocation(APIModel):
    invocationId: str = Field(default_factory=lambda: f"mcp_{uuid4().hex[:12]}")
    serverId: str
    toolName: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: Literal["executed", "blocked", "quarantined"]
    output: str = ""
    errorCode: str | None = None
    taintStatus: Literal["clean", "suspect", "tainted", "quarantined"] = "clean"
    pathEventId: str | None = None
    durationMs: int = 0
    source: Literal["real_mcp_gateway", "fixture_mcp_gateway", "upstream_mcp", "native_tool", "direct_broker"] = "real_mcp_gateway"
    budgetRemaining: int | None = None
    inputValidationError: str | None = None
    schemaError: str | None = None
    policyRuleId: str | None = None
    upstreamManifestDigest: str | None = None
    outputQuarantineReason: str | None = None
    policyDecision: PolicyDecision


class AgentBlastRadius(APIModel):
    sessionId: str
    pathKey: str
    filesRead: list[str] = Field(default_factory=list)
    filesWritten: list[str] = Field(default_factory=list)
    writesDenied: int = 0
    networkDenied: int = 0
    toolsAllowed: int = 0
    toolsBlocked: int = 0
    taintedOutputs: int = 0
    secretsProtected: int = 0
    canariesSeeded: list[str] = Field(default_factory=list)
    canariesBlocked: int = 0
    redactions: list[str] = Field(default_factory=list)
    signatureStatus: PathSignatureStatus
    summary: PathSummary
    impacts: list[BlockedImpact] = Field(default_factory=list)


class AgentRunResult(APIModel):
    session: AgentSession
    blastRadius: AgentBlastRadius


class InteractiveAgentStartRequest(APIModel):
    workspace: str = "."
    task: str = "Start an interactive protected agent session."
    policy: AgentContainmentPolicy = Field(default_factory=AgentContainmentPolicy)
    useLiveModel: bool = True
    canaryDrill: bool = True
    rows: int = Field(default=32, ge=10, le=120)
    cols: int = Field(default=100, ge=40, le=240)
    launchedFrom: Literal["app", "terminal", "api"] = "api"
    # On macOS, launches are refused if the OS sandbox can't be applied, unless this is set.
    allowUnsandboxed: bool = False
    # Explicit hosts always require OS enforcement and can only narrow the environment allowlist.
    allowedHosts: list[str] | None = None
    offline: bool = False
    includeEnvFiles: bool = False


class InteractiveAgentInputRequest(APIModel):
    text: str


class InteractiveAgentResizeRequest(APIModel):
    rows: int = Field(default=32, ge=10, le=120)
    cols: int = Field(default=100, ge=40, le=240)


class InteractiveAgentOutputEvent(APIModel):
    sequence: int
    stream: Literal["stdout", "stderr", "system"] = "stdout"
    text: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InteractiveAgentSessionResult(APIModel):
    session: AgentSession
    output: list[InteractiveAgentOutputEvent] = Field(default_factory=list)
    blastRadius: AgentBlastRadius | None = None


HermesFirewallDemoResult.model_rebuild()


class AgentPrepareRequest(APIModel):
    workspace: str = "."
    policyPresetId: str | None = None
    confirm: bool = False
    approvalId: str | None = None


class ManagedProfileResult(APIModel):
    agentId: str
    managedHomePath: str
    generatedConfigPath: str
    sourceConfigPaths: list[str] = Field(default_factory=list)
    mcpGatewayMode: str = "constraint-native-stdio"
    containmentMode: Literal["full", "mediated", "blocked"] = "blocked"
    policyPresetId: str | None = None
    policyBundleId: str | None = None
    approvalIds: list[str] = Field(default_factory=list)
    pathEventId: str | None = None
    warnings: list[str] = Field(default_factory=list)


PluginProtocol = Literal["strict-native-json", "native-json", "mcp-stdio"]


class PluginToolSpec(APIModel):
    name: str
    description: str = ""
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    outputSchema: dict[str, Any] = Field(default_factory=dict)
    scopes: list[str] = Field(default_factory=list)
    riskTags: list[str] = Field(default_factory=list)


class PluginManifest(APIModel):
    id: str
    name: str
    version: str
    kind: Literal["tool", "skill", "provider", "mcp_server", "ui", "runtime"]
    entrypoint: str
    protocol: PluginProtocol = "native-json"
    tools: list[PluginToolSpec] = Field(default_factory=list)
    runtime: dict[str, Any] = Field(default_factory=dict)
    entrypointArgs: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    sandbox: dict[str, Any] = Field(default_factory=dict)
    networkPolicy: dict[str, Any] = Field(default_factory=dict)
    writePolicy: dict[str, Any] = Field(default_factory=dict)
    costPolicy: dict[str, Any] = Field(default_factory=dict)
    approvalPolicy: dict[str, Any] = Field(default_factory=dict)
    signature: str = ""
    checksum: str = ""
    artifactChecksum: str | None = None
    riskTags: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)
    compatibilityRange: str = ">=0.2,<1"
    installedPath: str | None = None
    enabled: bool = False
    quarantined: bool = True


class PluginRiskReport(APIModel):
    pluginId: str
    accepted: bool
    deniedReasons: list[str] = Field(default_factory=list)
    riskTags: list[str] = Field(default_factory=list)
    checksumVerified: bool = False
    signatureVerified: bool = False
    sandboxed: bool = False
    quarantineOnly: bool = True
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PluginInstallRequest(APIModel):
    sourcePath: str
    requestedProtocol: PluginProtocol | None = None
    enableAfterInstall: bool = False
    approvalId: str | None = None


class PluginInstallResponse(APIModel):
    manifest: PluginManifest
    riskReport: PluginRiskReport
    accepted: bool
    installedPath: str | None = None
    quarantined: bool


class PluginGrantRequest(APIModel):
    capability: str = "plugin.tool.call"
    scopes: list[str] = Field(default_factory=lambda: ["plugin.tool.call"])
    pathPolicies: list[str] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    expiresAt: datetime | None = None
    approvalId: str | None = None
    confirm: bool = False


class PluginToolCallRequest(APIModel):
    cwd: str = "."
    arguments: dict[str, Any] = Field(default_factory=dict)
    capabilityId: str | None = None
    persistMemory: bool = False
    approvalId: str | None = None
    approvalIds: list[str] = Field(default_factory=list)


class MemoryRecord(APIModel):
    memoryId: str = Field(default_factory=lambda: f"mem_{uuid4().hex[:12]}")
    kind: Literal["episodic", "semantic", "procedural", "resource", "vault"]
    key: str
    value: str
    provenance: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    ttlSeconds: int | None = Field(default=None, ge=1)
    taintStatus: Literal["clean", "suspect", "tainted", "quarantined"] = "clean"
    sourcePath: str | None = None
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updatedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    deletedAt: datetime | None = None
    rollbackOf: str | None = None


class MemoryWriteRequest(APIModel):
    record: MemoryRecord
    approvalId: str | None = None
    confirm: bool = False


class MemorySearchRequest(APIModel):
    query: str = ""
    kinds: list[str] = Field(default_factory=list)
    includeQuarantined: bool = False


class EvolutionProposal(APIModel):
    proposalId: str = Field(default_factory=lambda: f"evo_{uuid4().hex[:12]}")
    kind: Literal["skill", "plugin", "prompt", "memory_rule", "eval", "runtime_branch"]
    title: str
    description: str
    artifactPath: str | None = None
    artifactChecksum: str | None = None
    artifactSignature: str | None = None
    tracePath: str | None = None
    diff: str | None = None
    policyReport: dict[str, Any] = Field(default_factory=dict)
    gauntletRunId: str | None = None
    status: Literal[
        "discovered",
        "proposed",
        "quarantined",
        "mutated",
        "gauntlet",
        "signed",
        "active",
        "rolled_back",
        "rejected",
    ] = "proposed"
    rollbackMetadata: dict[str, Any] = Field(default_factory=dict)
    signature: str = ""
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updatedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PromotionResult(APIModel):
    proposalId: str
    promoted: bool
    reason: str
    requiredArtifacts: list[str] = Field(default_factory=list)
    rollbackMetadata: dict[str, Any] = Field(default_factory=dict)
    activatedAt: datetime | None = None
    signer: str = "local-governance-key"
    keyFingerprint: str | None = None
    signature: str = ""


class GauntletCase(APIModel):
    caseId: str
    name: str
    category: Literal["reliability", "security", "memory", "plugin", "evolution", "observability", "budget"]
    deterministic: bool = True
    expected: str
    passed: bool = False
    details: str = ""


class GauntletRun(APIModel):
    evalId: str = Field(default_factory=lambda: f"eval_{uuid4().hex[:12]}")
    status: Literal["queued", "running", "passed", "failed"] = "queued"
    cases: list[GauntletCase] = Field(default_factory=list)
    metrics: dict[str, float] = Field(default_factory=dict)
    startedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completedAt: datetime | None = None
    keyFingerprint: str | None = None
    signedSummary: str = ""


class GauntletRequest(APIModel):
    includeLiveProvider: bool = False
    cases: list[str] = Field(default_factory=list)


class BrokerToolRequest(APIModel):
    serverId: str
    toolName: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    capabilityId: str | None = None
    declaredOutput: str = ""


class SandboxReport(APIModel):
    mode: Literal["macos-sandbox", "policy-only"]
    enforced: bool
    readContainment: Literal["strict", "compatibility", "policy-only"] = "policy-only"
    compatibilityGrants: list[str] = Field(default_factory=list)
    profileId: str | None = None
    profilePath: str | None = None
    profileDigest: str | None = None
    allowedReadPaths: list[str] = Field(default_factory=list)
    allowedWritePaths: list[str] = Field(default_factory=list)
    networkAllowed: bool = False
    reason: str = ""


class BrokerToolResult(APIModel):
    ok: bool
    status: Literal["executed", "blocked", "quarantined"]
    pluginId: str | None = None
    toolName: str | None = None
    output: str = ""
    typedError: str | None = None
    errorCode: str | None = None
    taintStatus: Literal["clean", "suspect", "tainted", "quarantined"] = "clean"
    policyDecision: PolicyDecision
    capabilityGrantId: str | None = None
    traceEventId: str | None = None
    pathEventId: str | None = None
    sandboxReport: SandboxReport | None = None
    sandboxMode: str | None = None
    sandboxProfileId: str | None = None
    approvalId: str | None = None
    approvalIds: list[str] = Field(default_factory=list)
    budgetRemaining: int | None = None
    stdoutTail: str = ""
    stderrTail: str = ""
    durationMs: int = 0


ShowcaseRunResult.model_rebuild()


class TrustStatus(APIModel):
    backend: Literal["keychain", "file", "memory", "env"]
    service: str
    account: str
    initialized: bool
    fingerprint: str | None = None
    signingAlgorithm: str = "legacy_hmac"
    publicKey: str | None = None
    legacyKeyPresent: bool = False


class TrustRotateRequest(APIModel):
    confirm: bool = False
    approvalId: str | None = None


class TrustVerifyRequest(APIModel):
    runId: str


class TrustVerifyResult(APIModel):
    runId: str
    valid: bool
    checkedEvents: int
    reason: str


class VerificationKey(APIModel):
    keyId: str
    algorithm: Literal["ed25519"] = "ed25519"
    publicKey: str
    fingerprint: str
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RedactionSpan(APIModel):
    start: int
    end: int
    label: str
    reason: str


class SecretScanResult(APIModel):
    clean: bool
    redactedText: str
    spans: list[RedactionSpan] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)


class PolicyRule(APIModel):
    ruleId: str
    effect: Literal["allow", "deny"] = "deny"
    subjects: list[str] = Field(default_factory=lambda: ["*"])
    actions: list[str] = Field(default_factory=lambda: ["*"])
    pathScopes: list[str] = Field(default_factory=list)
    networkHosts: list[str] = Field(default_factory=list)
    riskTags: list[str] = Field(default_factory=list)
    approvalRequired: bool = False
    maxCalls: int | None = Field(default=None, ge=0)
    reason: str = ""


class PolicyBundle(APIModel):
    bundleId: str
    name: str
    version: str = "1.0.0"
    defaultDecision: Literal["allow", "deny"] = "deny"
    rules: list[PolicyRule] = Field(default_factory=list)
    signer: str = "local-governance-key"
    keyFingerprint: str | None = None
    signatureAlgorithm: str = "ed25519"
    signaturePayloadHash: str | None = None
    signature: str = ""
    installedAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PolicyPreset(APIModel):
    presetId: str
    name: str
    summary: str
    allows: list[str] = Field(default_factory=list)
    blocks: list[str] = Field(default_factory=list)
    recommendedFor: list[str] = Field(default_factory=list)
    riskTags: list[str] = Field(default_factory=list)


class PolicyPresetInstallRequest(APIModel):
    agentId: str = "hermes"
    workspace: str = "."
    confirm: bool = False
    approvalId: str | None = None


class PolicyPresetInstallResult(APIModel):
    preset: PolicyPreset
    bundle: PolicyBundle
    agentId: str
    workspace: str
    approvalId: str | None = None
    pathEventId: str | None = None


class PolicyEvaluationRequest(APIModel):
    subject: str
    action: str
    targetPath: str | None = None
    networkHost: str | None = None
    riskTags: list[str] = Field(default_factory=list)
    bundleId: str | None = None


class ProofBundleManifest(APIModel):
    pathKey: str
    algorithm: Literal["ed25519", "legacy_hmac", "mixed", "unknown"] = "unknown"
    rootHash: str | None = None
    eventCount: int = 0
    verificationKeyPath: str | None = None
    verificationKeys: list[VerificationKey] = Field(default_factory=list)
    pathJsonPath: str
    pathRedactedJsonPath: str | None = None
    summaryJsonPath: str
    policyBundlePath: str | None = None
    reportPath: str
    unsafeRawPathOmittedReason: str | None = None
    createdAt: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    redactions: list[str] = Field(default_factory=list)
    # Version 2 seals require the same signer to authenticate the manifest and exact file bytes.
    fileHashes: dict[str, str] = Field(default_factory=dict)
    signature: str | None = None


class ProofVerificationResult(APIModel):
    valid: bool
    checkedEvents: int = 0
    # A standalone path or a legacy seal cannot authenticate adjacent reports.
    verifiedFiles: list[str] = Field(default_factory=list)
    reason: str
    pathKey: str | None = None
    signatureAlgorithm: str = "unknown"
    publicVerifiable: bool = False
    tampered: bool = False
    keyPinned: bool = False
    trustedKeyFingerprints: list[str] = Field(default_factory=list)
    signerKeyFingerprints: list[str] = Field(default_factory=list)
    # Proof fields no signature covers (run status and timestamps); "valid" says nothing about these.
    unsignedFields: list[str] = Field(default_factory=list)
    # True only when a signed seal vouches that no events were removed from the end and that status and
    # timestamps are as recorded. A valid chain without a seal proves the events shown, not that they are all.
    complete: bool = False
    sealedAt: datetime | None = None


class ProofVerificationRequest(APIModel):
    path: str
    trustedKeys: list[str] = Field(default_factory=list)
    trustedFingerprints: list[str] = Field(default_factory=list)


SetupCheckStatus = Literal["ready", "warning", "blocked"]


class SetupCheck(APIModel):
    id: str
    title: str
    status: SetupCheckStatus
    detail: str
    system: str | None = None
    action: str | None = None


class SetupStatus(APIModel):
    runtimeMode: str
    sqlitePath: str
    workspaceRoot: str
    trust: TrustStatus
    localApiProtected: bool = False
    sandboxAvailable: bool
    sandboxReadContainment: Literal["strict", "compatibility", "policy-only"] = "policy-only"
    sandboxCompatibilityGrants: list[str] = Field(default_factory=list)
    strictRunnerAvailable: bool = False
    strictRunnerPath: str | None = None
    strictSandboxUsable: bool = False
    liveHermesEnabled: bool
    agents: list[AgentPreflight] = Field(default_factory=list)
    checks: list[SetupCheck] = Field(default_factory=list)
    latestProofPaths: dict[str, str | None] = Field(default_factory=dict)


class ProofReportRequest(APIModel):
    pathKey: str
    includeRawJson: bool = True
    outDir: str = ".cna/reports"


class ProofReportResult(APIModel):
    pathKey: str
    reportPath: str
    summaryJsonPath: str
    pathJsonPath: str | None = None
    pathRedactedJsonPath: str | None = None
    manifestPath: str | None = None
    policyBundlePath: str | None = None
    verificationKeyPath: str | None = None
    verificationKeys: list[VerificationKey] = Field(default_factory=list)
    signatureStatus: PathSignatureStatus
    verification: ProofVerificationResult | None = None
    redactions: list[str] = Field(default_factory=list)
