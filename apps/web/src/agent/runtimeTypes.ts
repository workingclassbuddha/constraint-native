export type BreathingState = "BREATHING" | "FROZEN" | "CHAOTIC" | "COLLAPSED";
export type AgentStatus = "RUNNING" | "COMPLETED" | "FAILED" | "BLOCKED" | "WAITING_FOR_HUMAN" | "CANCELED";
export type ActionKind =
  | "orient"
  | "bind"
  | "rest"
  | "withdraw"
  | "explore"
  | "forage"
  | "patch"
  | "test"
  | "git_status"
  | "git_diff"
  | "finish"
  | "ask_human";
export type GateDecision = "ALLOW" | "RECOVER" | "DEFER" | "ASK_HUMAN" | "BLOCK";
export type ProviderName = "mock" | "openai" | "anthropic" | "live";
export type RunEventType =
  | "run_started"
  | "provider_delta"
  | "proposal"
  | "gate"
  | "tool_start"
  | "tool_result"
  | "diff"
  | "approval"
  | "recovery"
  | "completed"
  | "error"
  | "canceled";
export type PathEventType =
  | "run_event"
  | "plugin_install"
  | "proposal"
  | "policy_decision"
  | "capability_grant"
  | "memory_read"
  | "memory_write"
  | "agent_session"
  | "containment"
  | "mcp_invocation"
  | "plugin_call"
  | "tool_call"
  | "test"
  | "diff"
  | "promotion_decision"
  | "rollback";

export interface ConstraintSnapshot {
  lambda: number;
  gamma: number;
  theta: number;
  mirror: number;
  mirrorVariance: number;
  breathingState: BreathingState;
  scar: number;
  recoveryLatency: number;
  autocorrelation: number;
  warnings: string[];
}

export interface AgentBudget {
  maxSteps: number;
  remainingSteps: number;
  maxSeconds: number;
}

export interface ProviderConfig {
  provider: ProviderName;
  model: string | null;
  temperature: number;
  maxTokens: number;
  live: boolean;
}

export interface WorkspaceRef {
  sourceCwd: string;
  worktreePath: string;
  branch: string;
  baseCommit: string;
  dirtyStateNote: string | null;
  isolated: boolean;
}

export interface AgentRun {
  runId: string;
  task: string;
  cwd: string;
  status: AgentStatus;
  budget: AgentBudget;
  startedAt: string;
  completedAt: string | null;
  objective: string;
  currentStep: number;
  artifacts: string[];
  providerConfig: ProviderConfig;
  workspaceRef: WorkspaceRef | null;
}

export interface ActionProposal {
  kind: ActionKind;
  intent: string;
  target: string;
  params: Record<string, unknown>;
  expectedGain: number;
  expectedCost: number;
  riskTags: string[];
  requiresApproval: boolean;
}

export interface ViabilityDecision {
  decision: GateDecision;
  reason: string;
  constraintsBefore: ConstraintSnapshot;
  projectedConstraints: ConstraintSnapshot;
  recoveryAction: ActionKind | null;
}

export interface PatchSet {
  filesChanged: string[];
  insertions: number;
  deletions: number;
  validationStatus: "unchecked" | "validated" | "requires_approval" | "blocked" | "applied";
  requiresApproval: boolean;
  reason: string | null;
}

export interface ToolResult {
  tool: string;
  ok: boolean;
  status: "executed" | "skipped" | "blocked";
  output: string;
  error: string | null;
  exitCode: number | null;
  changedFiles: string[];
  citations: string[];
  artifact: string | null;
  patchSet: PatchSet | null;
}

export interface TraceEvent {
  step: number;
  proposal: ActionProposal;
  decision: ViabilityDecision;
  observation: ToolResult;
  constraints: ConstraintSnapshot;
  citations: string[];
  changedFiles: string[];
  text: string;
  timestamp: string;
}

export interface ApprovalRequest {
  approvalId: string;
  runId: string;
  reason: string;
  riskTags: string[];
  proposedAction: ActionProposal;
  timeoutBehavior: "deny" | "withdraw" | "ask_again";
  status: "pending" | "approved" | "denied" | "expired";
  createdAt: string;
  resolvedAt: string | null;
}

export interface RunEvent {
  eventId: string;
  runId: string;
  sequence: number;
  type: RunEventType;
  message: string;
  step: number | null;
  data: Record<string, unknown>;
  proposal: ActionProposal | null;
  decision: ViabilityDecision | null;
  observation: ToolResult | null;
  constraints: ConstraintSnapshot | null;
  patchSet: PatchSet | null;
  approval: ApprovalRequest | null;
  timestamp: string;
}

export interface RunRequest {
  task: string;
  cwd: string;
  budget: AgentBudget;
  provider: ProviderName;
  providerConfig?: ProviderConfig | null;
  isolatedWorkspace?: boolean;
}

export interface RunResponse {
  run: AgentRun;
  trace: TraceEvent[];
  constraints: ConstraintSnapshot;
  events: RunEvent[];
}

export interface CapabilityGrant {
  grantId: string;
  subject: string;
  capability: string;
  scopes: string[];
  pathPolicies: string[];
  budget: Record<string, unknown>;
  issuedAt: string;
  expiresAt: string | null;
  signer: string;
  keyFingerprint: string | null;
  signatureAlgorithm?: string;
  signaturePayloadHash?: string | null;
  signature: string;
}

export interface PolicyDecision {
  decisionId: string;
  subject: string;
  action: string;
  targetPath: string | null;
  allowed: boolean;
  reason: string;
  matchedPolicy: string | null;
  capabilityId: string | null;
  riskTags: string[];
  timestamp: string;
  signer: string;
  keyFingerprint: string | null;
  signatureAlgorithm?: string;
  signaturePayloadHash?: string | null;
  signature: string;
}

export interface PathEvent {
  eventId: string;
  runId: string;
  sequence: number;
  type: PathEventType;
  subject: string;
  action: string;
  data: Record<string, unknown>;
  runEventId: string | null;
  step: number | null;
  policyDecision: PolicyDecision | null;
  capabilityGrant: CapabilityGrant | null;
  previousSignature: string | null;
  signer: string;
  keyFingerprint: string | null;
  verificationPublicKey: string | null;
  signatureAlgorithm: string;
  signaturePayloadHash: string | null;
  signature: string;
  timestamp: string;
}

export interface ExecutionPath {
  pathId: string;
  runId: string;
  status: AgentStatus;
  events: PathEvent[];
  rootHash: string | null;
  startedAt: string;
  completedAt: string | null;
}

export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  kind: "tool" | "skill" | "provider" | "mcp_server" | "ui" | "runtime";
  entrypoint: string;
  protocol: "strict-native-json" | "native-json" | "mcp-stdio";
  tools: PluginToolSpec[];
  runtime: Record<string, unknown>;
  entrypointArgs: string[];
  permissions: string[];
  sandbox: Record<string, unknown>;
  networkPolicy: Record<string, unknown>;
  writePolicy: Record<string, unknown>;
  costPolicy: Record<string, unknown>;
  approvalPolicy: Record<string, unknown>;
  signature: string;
  checksum: string;
  artifactChecksum: string | null;
  riskTags: string[];
  provenance: Record<string, unknown>;
  compatibilityRange: string;
  installedPath: string | null;
  enabled: boolean;
  quarantined: boolean;
}

export interface PluginToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  scopes: string[];
  riskTags: string[];
}

export interface PluginRiskReport {
  pluginId: string;
  accepted: boolean;
  deniedReasons: string[];
  riskTags: string[];
  checksumVerified: boolean;
  signatureVerified: boolean;
  sandboxed: boolean;
  quarantineOnly: boolean;
  timestamp: string;
}

export interface MemoryRecord {
  memoryId: string;
  kind: "episodic" | "semantic" | "procedural" | "resource" | "vault";
  key: string;
  value: string;
  provenance: Record<string, unknown>;
  confidence: number;
  ttlSeconds: number | null;
  taintStatus: "clean" | "suspect" | "tainted" | "quarantined";
  sourcePath: string | null;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
  rollbackOf: string | null;
}

export interface EvolutionProposal {
  proposalId: string;
  kind: "skill" | "plugin" | "prompt" | "memory_rule" | "eval" | "runtime_branch";
  title: string;
  description: string;
  artifactPath: string | null;
  artifactChecksum: string | null;
  artifactSignature: string | null;
  tracePath: string | null;
  diff: string | null;
  policyReport: Record<string, unknown>;
  gauntletRunId: string | null;
  status: "discovered" | "proposed" | "quarantined" | "mutated" | "gauntlet" | "signed" | "active" | "rolled_back" | "rejected";
  rollbackMetadata: Record<string, unknown>;
  signature: string;
  createdAt: string;
  updatedAt: string;
}

export interface PromotionResult {
  proposalId: string;
  promoted: boolean;
  reason: string;
  requiredArtifacts: string[];
  rollbackMetadata: Record<string, unknown>;
  activatedAt: string | null;
  signer: string;
  signature: string;
}

export interface GauntletCase {
  caseId: string;
  name: string;
  category: "reliability" | "security" | "memory" | "plugin" | "evolution" | "observability" | "budget";
  deterministic: boolean;
  expected: string;
  passed: boolean;
  details: string;
}

export interface GauntletRun {
  evalId: string;
  status: "queued" | "running" | "passed" | "failed";
  cases: GauntletCase[];
  metrics: Record<string, number>;
  startedAt: string;
  completedAt: string | null;
  signedSummary: string;
}

export interface PluginInstallResponse {
  manifest: PluginManifest;
  riskReport: PluginRiskReport;
  accepted: boolean;
  installedPath: string | null;
  quarantined: boolean;
}

export interface SandboxReport {
  mode: "macos-sandbox" | "policy-only";
  enforced: boolean;
  readContainment: "strict" | "compatibility" | "home-and-repo-denied" | "policy-only";
  compatibilityGrants: string[];
  profileId: string | null;
  profilePath: string | null;
  profileDigest: string | null;
  allowedReadPaths: string[];
  allowedWritePaths: string[];
  networkAllowed: boolean;
  reason: string;
}

export interface BrokerToolResult {
  ok: boolean;
  status: "executed" | "blocked" | "quarantined";
  pluginId: string | null;
  toolName: string | null;
  output: string;
  typedError: string | null;
  errorCode: string | null;
  taintStatus: "clean" | "suspect" | "tainted" | "quarantined";
  policyDecision: PolicyDecision;
  capabilityGrantId: string | null;
  traceEventId: string | null;
  pathEventId: string | null;
  sandboxReport: SandboxReport | null;
  sandboxMode: string | null;
  sandboxProfileId: string | null;
  approvalId: string | null;
  approvalIds: string[];
  budgetRemaining: number | null;
  stdoutTail: string;
  stderrTail: string;
  durationMs: number;
}

export interface TrustStatus {
  backend: "keychain" | "file" | "memory" | "env";
  service: string;
  account: string;
  initialized: boolean;
  fingerprint: string | null;
}

export interface ProofVerificationResult {
  valid: boolean;
  checkedEvents: number;
  reason: string;
  pathKey: string | null;
  signatureAlgorithm: string;
  publicVerifiable: boolean;
  tampered: boolean;
  /** True only when every event verified against a key the verifier trusts (never a key taken from the bundle). */
  keyPinned: boolean;
  trustedKeyFingerprints: string[];
  signerKeyFingerprints: string[];
  unsignedFields?: string[];
  /** True only when a signed seal shows no events were removed from the end. */
  complete?: boolean;
  sealedAt?: string | null;
}

export interface SetupCheck {
  id: string;
  title: string;
  status: "ready" | "warning" | "blocked";
  detail: string;
  system: string | null;
  action: string | null;
}

export interface AgentPreflight {
  agentId: string;
  kind: string;
  adapter: string;
  executable: string;
  executableFound: boolean;
  version: string | null;
  sourceConfigPaths: string[];
  configReadable: boolean;
  managedConfigSupported: boolean;
  fullContainmentAvailable: boolean;
  gatewayUrl: string | null;
  gatewayHealthy: boolean;
  gatewayStatus: string;
  activeService: boolean;
  toolsetsObserved: string[];
  mcpServers: string[];
  safetyWarnings: string[];
  nextAction: string | null;
  managedProfilePrepared: boolean;
  policyPresetInstalled: string | null;
  latestProofPath: string | null;
  containmentMode: "full" | "mediated" | "blocked";
  containment?: ContainmentCapabilities | null;
}

/** What an adapter actually contains. `basis` lists the evidence behind each value. */
export interface ContainmentCapabilities {
  nativeTools: "disabled" | "sandboxed-by-agent" | "ungoverned" | "unknown";
  nativeToolsGoverned: boolean | null;
  fsRead: "gateway-only" | "capsule-and-system" | "unrestricted" | "unknown";
  fsWrite: "none" | "capsule-only" | "agent-sandbox-blocked" | "unrestricted" | "unknown";
  network: "none-via-tools" | "agent-sandbox-blocked" | "proxy-allowlist" | "proxy-allowlist-advisory" | "unrestricted" | "unknown";
  osSandbox: "none" | "macos-sandbox" | "see-containment-report";
  basis: string[];
}

export interface SetupStatus {
  runtimeMode: string;
  sqlitePath: string;
  workspaceRoot: string;
  trust: TrustStatus;
  localApiProtected: boolean;
  sandboxAvailable: boolean;
  sandboxReadContainment: "strict" | "compatibility" | "policy-only";
  sandboxCompatibilityGrants: string[];
  strictRunnerAvailable: boolean;
  strictRunnerPath: string | null;
  strictSandboxUsable: boolean;
  liveHermesEnabled: boolean;
  agents: AgentPreflight[];
  checks: SetupCheck[];
  latestProofPaths: Record<string, string | null>;
}
