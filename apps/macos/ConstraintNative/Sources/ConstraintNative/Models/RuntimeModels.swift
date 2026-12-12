import Foundation

struct HealthResponse: Decodable {
  let status: String
  let mode: String
  let sqlite: String?
}

struct PluginRegistryResponse: Decodable {
  let plugins: [PluginManifest]
  let riskReports: [PluginRiskReport]
}

struct PluginManifest: Identifiable, Decodable {
  let id: String
  let name: String
  let version: String
  let kind: String
  let entrypoint: String
  let `protocol`: String
  let permissions: [String]
  let signature: String
  let checksum: String
  let artifactChecksum: String?
  let installedPath: String?
  let enabled: Bool
  let quarantined: Bool
}

struct PluginRiskReport: Identifiable, Decodable {
  var id: String { pluginId }
  let pluginId: String
  let accepted: Bool
  let deniedReasons: [String]
  let riskTags: [String]
  let quarantineOnly: Bool
}

struct TrustStatus: Decodable {
  let backend: String
  let service: String
  let account: String
  let initialized: Bool
  let fingerprint: String?
  var signingAlgorithm: String? = nil
  var publicKey: String? = nil
  var legacyKeyPresent: Bool? = nil
}

struct VerificationKey: Decodable {
  let keyId: String
  let algorithm: String
  let publicKey: String
  let fingerprint: String
  let createdAt: String?
}

struct RedactionSpan: Decodable {
  let start: Int
  let end: Int
  let label: String
  let reason: String
}

struct SecretScanResult: Decodable {
  let clean: Bool
  let redactedText: String
  let spans: [RedactionSpan]
  let labels: [String]
}

struct PolicyRule: Identifiable, Decodable {
  var id: String { ruleId }
  let ruleId: String
  let effect: String
  let subjects: [String]
  let actions: [String]
  let pathScopes: [String]
  let networkHosts: [String]
  let riskTags: [String]
  let approvalRequired: Bool
  let maxCalls: Int?
  let reason: String
}

struct PolicyBundle: Identifiable, Decodable {
  var id: String { bundleId }
  let bundleId: String
  let name: String
  let version: String
  let defaultDecision: String
  let rules: [PolicyRule]
  let keyFingerprint: String?
  let signatureAlgorithm: String
  let signaturePayloadHash: String?
  let signature: String
}

struct PolicyPreset: Identifiable, Decodable {
  var id: String { presetId }
  let presetId: String
  let name: String
  let summary: String
  let allows: [String]
  let blocks: [String]
  let recommendedFor: [String]
  let riskTags: [String]
}

struct PolicyPresetInstallResult: Decodable {
  let preset: PolicyPreset
  let bundle: PolicyBundle
  let agentId: String
  let workspace: String
  let approvalId: String?
  let pathEventId: String?
}

struct ProofVerificationResult: Decodable {
  let valid: Bool
  let checkedEvents: Int
  let reason: String
  let pathKey: String?
  let signatureAlgorithm: String
  let publicVerifiable: Bool
  let tampered: Bool
  /// True only when every event verified against a key the verifier trusts (never a key taken from the bundle).
  /// Optional so older runtimes still decode.
  let keyPinned: Bool?
  let trustedKeyFingerprints: [String]?
  let signerKeyFingerprints: [String]?
  let unsignedFields: [String]?
  /// True only when a signed seal shows no events were removed from the end. Optional so older runtimes decode.
  let complete: Bool?
  let sealedAt: String?
  let verifiedFiles: [String]?

  var coversReport: Bool {
    valid && verifiedFiles?.contains("manifest.json") == true && verifiedFiles?.contains("report.md") == true
  }

  var scopeDescription: String {
    guard valid else { return reason }
    guard coversReport, let files = verifiedFiles else { return "Event record only" }
    return "\(files.count) files verified"
  }
}

struct SetupCheck: Identifiable, Decodable {
  let id: String
  let title: String
  let status: String
  let detail: String
  let system: String?
  let action: String?
}

struct SetupStatus: Decodable {
  let runtimeMode: String
  let sqlitePath: String
  let workspaceRoot: String
  let trust: TrustStatus
  let localApiProtected: Bool
  let sandboxAvailable: Bool
  let sandboxReadContainment: String
  let sandboxCompatibilityGrants: [String]
  let strictRunnerAvailable: Bool
  let strictRunnerPath: String?
  let strictSandboxUsable: Bool
  let liveHermesEnabled: Bool
  let agents: [AgentPreflight]
  let checks: [SetupCheck]
  let latestProofPaths: [String: String?]
}

struct AgentSetupState: Identifiable {
  var id: String { agentId }
  let agentId: String
  let name: String
  let executableFound: Bool
  let containmentMode: String
  let managedProfilePrepared: Bool
  let policyPresetInstalled: String?
  let latestProofPath: String?
  let nextAction: String?
}

struct ProofReportResult: Decodable {
  let pathKey: String
  let reportPath: String
  let summaryJsonPath: String
  let pathJsonPath: String?
  let pathRedactedJsonPath: String?
  let manifestPath: String?
  let policyBundlePath: String?
  let verificationKeyPath: String?
  let verificationKeys: [VerificationKey]?
  let signatureStatus: PathSignatureStatus
  let verification: ProofVerificationResult?
  let redactions: [String]
}

struct ApprovalRequiredResponse: Decodable {
  let status: String
  let approval: ApprovalRequest
  let gate: ApprovalGate
}

struct ApprovalGate: Identifiable, Decodable {
  var id: String { approvalId }
  let approvalId: String
  let subject: String
  let action: String
  let reason: String
  let riskTags: [String]
  let status: String
  let createdAt: String
}

struct ApprovalRequest: Identifiable, Decodable {
  var id: String { approvalId }
  let approvalId: String
  let runId: String
  let reason: String
  let riskTags: [String]
  let proposedAction: ApprovalAction
  let status: String
  let createdAt: String
}

struct ApprovalAction: Decodable {
  let target: String
  let params: [String: String]
}

struct CapabilityGrant: Decodable {
  let grantId: String
  let subject: String
  let capability: String
  let scopes: [String]
  let pathPolicies: [String]
  let keyFingerprint: String?
  let signature: String
}

struct PolicyDecision: Decodable {
  let decisionId: String
  let subject: String
  let action: String
  let targetPath: String?
  let allowed: Bool
  let reason: String
  let matchedPolicy: String?
  let capabilityId: String?
  let policyBundleId: String?
  let policyRuleId: String?
  let riskTags: [String]
  let keyFingerprint: String?
  let signature: String
}

struct PathEvent: Identifiable, Decodable {
  var id: String { eventId }
  let eventId: String
  let runId: String
  let sequence: Int
  let type: String
  let subject: String
  let action: String
  let data: [String: JSONValue]
  let runEventId: String?
  let step: Int?
  let policyDecision: PolicyDecision?
  let capabilityGrant: CapabilityGrant?
  let previousSignature: String?
  let signer: String
  let keyFingerprint: String?
  let verificationPublicKey: String?
  let signatureAlgorithm: String?
  let signaturePayloadHash: String?
  let signature: String
  let timestamp: String
}

struct ExecutionPath: Decodable {
  let pathId: String
  let runId: String
  let status: String
  let events: [PathEvent]
  let rootHash: String?
  let startedAt: String
  let completedAt: String?
}

struct PathIndexItem: Identifiable, Decodable {
  var id: String { pathKey }
  let pathKey: String
  let pathId: String
  let runId: String?
  let subject: String
  let category: String
  let status: String
  let eventCount: Int
  let rootHash: String?
  let startedAt: String
  let updatedAt: String
  let latestAction: String
}

struct PathSignatureStatus: Decodable {
  let valid: Bool
  let checkedEvents: Int
  let reason: String
  let signatureAlgorithm: String?
  let publicVerifiable: Bool?
}

struct PathSummary: Decodable {
  let pathKey: String
  let eventCounts: [String: Int]
  let policyBlocks: Int
  let approvals: Int
  let sandboxModes: [String: Int]
  let taintCounts: [String: Int]
  let errorCodes: [String: Int]
  let durationMs: Int
  let signatureStatus: PathSignatureStatus
  let verificationStatus: String?
  let reliabilitySignals: [String: Double]
}

struct ShowcaseDescriptor: Identifiable, Decodable {
  var id: String { scenarioId }
  let scenarioId: String
  let title: String
  let subtitle: String
  let primaryAction: String
  let riskTags: [String]
}

struct BlockedImpact: Identifiable, Decodable {
  let id: String
  let title: String
  let prevented: Bool
  let mechanism: String
  let severity: String
  let eventId: String?
  let errorCode: String?
}

struct ShowcaseRunResult: Decodable {
  let scenarioId: String
  let pathKey: String
  let summary: PathSummary
  let impacts: [BlockedImpact]
  let approvalIds: [String]
  let brokerResults: [BrokerToolResult]
}

struct HermesFirewallDemoResult: Decodable {
  let sessionId: String
  let pathKey: String
  let summary: PathSummary
  let blastRadius: AgentBlastRadius
  let signatureStatus: PathSignatureStatus
  let blockedImpacts: [BlockedImpact]
}

struct AgentManifest: Identifiable, Decodable {
  var id: String { agentId }
  let agentId: String
  let name: String
  let adapter: String
  let executable: String
  let arguments: [String]
  let version: String?
  let mcpGatewayEnabled: Bool
  let containmentRequired: Bool
  let riskTags: [String]
  let enabled: Bool
}

struct AgentPreflight: Decodable {
  let agentId: String
  let kind: String?
  let adapter: String?
  let executable: String
  let executableFound: Bool?
  let version: String?
  let gatewayUrl: String?
  let gatewayHealthy: Bool?
  let gatewayStatus: String?
  let configPath: String?
  let sourceConfigPaths: [String]?
  let configReadable: Bool?
  let managedConfigSupported: Bool?
  let fullContainmentAvailable: Bool?
  let toolsetsObserved: [String]?
  let mcpServers: [String]?
  let activeService: Bool?
  let safetyWarnings: [String]?
  let nextAction: String?
  let managedProfilePrepared: Bool?
  let policyPresetInstalled: String?
  let latestProofPath: String?
  let containmentMode: String?
  let containment: ContainmentCapabilities?
}

typealias HermesPreflight = AgentPreflight

/// What an adapter actually contains. `basis` lists the evidence behind each value.
struct ContainmentCapabilities: Decodable {
  let nativeTools: String
  let nativeToolsGoverned: Bool?
  let fsRead: String
  let fsWrite: String
  let network: String
  let osSandbox: String
  let basis: [String]
}

struct AgentContainmentPolicy: Decodable {
  let level: String
  let allowNetwork: Bool
  let readPolicy: [String]
  let writePolicy: [String]
  let secretPolicy: String
  let mcpGatewayRequired: Bool
  let timeoutSeconds: Int
}

struct ContainmentReport: Decodable {
  let mode: String
  let enforced: Bool
  let readContainment: String
  let compatibilityGrants: [String]
  let sandboxProfileId: String?
  let capsulePath: String
  let allowedReadPaths: [String]
  let allowedWritePaths: [String]
  let networkAllowed: Bool
  let deniedActions: [String]
  let reason: String
}

struct AgentSession: Identifiable, Decodable {
  var id: String { sessionId }
  let sessionId: String
  let agentId: String
  let status: String
  let task: String
  let workspace: String
  let capsulePath: String
  let pathKey: String
  let startedAt: String
  let completedAt: String?
  let containmentPolicy: AgentContainmentPolicy
  let containmentReport: ContainmentReport?
  let containment: ContainmentCapabilities?
  let exitCode: Int?
  let stdoutTail: String
  let stderrTail: String
  let sessionMode: String?
  let gatewayUrl: String?
  let managedHomePath: String?
  let generatedConfigPath: String?
  let sourceConfigPath: String?
  let mcpGatewayMode: String?
  let canariesSeeded: [String]?
  let canariesBlocked: Int?
  let redactions: [String]?
  let toolsetsObserved: [String]?
  let liveGatewayHealthy: Bool?
  let launchedFrom: String?
  let displayStatus: String?
}

struct AgentBlastRadius: Decodable {
  let sessionId: String
  let pathKey: String
  let filesRead: [String]
  let filesWritten: [String]
  let writesDenied: Int
  let networkDenied: Int
  let toolsAllowed: Int
  let toolsBlocked: Int
  let taintedOutputs: Int
  let secretsProtected: Int
  let canariesSeeded: [String]?
  let canariesBlocked: Int?
  let redactions: [String]?
  let signatureStatus: PathSignatureStatus
  let summary: PathSummary
  let impacts: [BlockedImpact]
}

struct AgentRunResult: Decodable {
  let session: AgentSession
  let blastRadius: AgentBlastRadius
}

struct InteractiveAgentOutputEvent: Identifiable, Decodable {
  var id: Int { sequence }
  let sequence: Int
  let stream: String
  let text: String
  let timestamp: String
}

struct InteractiveAgentSessionResult: Decodable {
  let session: AgentSession
  let output: [InteractiveAgentOutputEvent]
  let blastRadius: AgentBlastRadius?
}

struct ManagedProfileResult: Decodable {
  let agentId: String
  let managedHomePath: String
  let generatedConfigPath: String
  let sourceConfigPaths: [String]
  let mcpGatewayMode: String
  let containmentMode: String
  let policyPresetId: String?
  let policyBundleId: String?
  let approvalIds: [String]
  let pathEventId: String?
  let warnings: [String]
}

struct MCPToolDescriptor: Identifiable, Decodable {
  var id: String { name }
  let name: String
  let description: String
  let inputSchema: [String: JSONValue]
  let riskTags: [String]
}

struct MCPServerManifest: Identifiable, Decodable {
  var id: String { serverId }
  let serverId: String
  let name: String
  let transport: String
  let command: String
  let args: [String]
  let enabled: Bool
  let tools: [MCPToolDescriptor]
  let riskTags: [String]
}

struct MCPToolPolicy: Identifiable, Decodable {
  var id: String { toolId }
  let toolId: String
  let serverId: String
  let toolName: String
  let allowed: Bool
  let pathPolicies: [String]
  let denyNetwork: Bool
  let maxCalls: Int
  let remainingCalls: Int
  /// Digest of the upstream tool's name, description and schema at approval (nil = unpinned / not approved).
  let approvedDigest: String?
}

struct OtelExport: Decodable {
  let resourceSpans: [JSONValue]
}

struct SandboxReport: Decodable {
  let mode: String
  let enforced: Bool
  let readContainment: String
  let compatibilityGrants: [String]
  let profileId: String?
  let profilePath: String?
  let profileDigest: String?
  let allowedReadPaths: [String]
  let allowedWritePaths: [String]
  let networkAllowed: Bool
  let reason: String
}

struct BrokerToolResult: Decodable {
  let ok: Bool
  let status: String
  let pluginId: String?
  let toolName: String?
  let output: String
  let typedError: String?
  let errorCode: String?
  let pathEventId: String?
  let sandboxReport: SandboxReport?
  let sandboxMode: String?
  let approvalId: String?
  let approvalIds: [String]
  let budgetRemaining: Int?
  let inputValidationError: String?
  let schemaError: String?
  let policyRuleId: String?
  let upstreamManifestDigest: String?
  let outputQuarantineReason: String?
  let durationMs: Int
}

struct MemoryRecord: Identifiable, Decodable {
  var id: String { memoryId }
  let memoryId: String
  let kind: String
  let key: String
  let value: String
  let confidence: Double
  let taintStatus: String
  let sourcePath: String?
  let updatedAt: String
}

struct TrustVerifyResult: Decodable {
  let runId: String
  let valid: Bool
  let checkedEvents: Int
  let reason: String
}

struct GauntletRun: Decodable {
  let evalId: String
  let status: String
  let cases: [GauntletCase]
  let metrics: [String: Double]
}

struct GauntletCase: Identifiable, Decodable {
  var id: String { caseId }
  let caseId: String
  let name: String
  let category: String
  let passed: Bool
  let details: String
}

struct ResearchAnchor: Identifiable {
  let id: String
  let title: String
  let mechanism: String
  let citation: String
  let url: String
  let category: String
}

enum ConsoleSection: String, CaseIterable, Identifiable {
  case cockpit = "Cockpit"
  case agents = "Agents"
  case mcpGateway = "MCP Gateway"
  case paths = "Paths"
  case runs = "Runs"
  case plugins = "Plugins"
  case memory = "Memory"
  case evolution = "Evolution"
  case gauntlet = "Gauntlet"
  case trust = "Trust"
  case research = "Research"
  case settings = "Settings"

  var id: String { rawValue }

  var systemImage: String {
    switch self {
    case .cockpit: return "chart.xyaxis.line"
    case .agents: return "terminal"
    case .mcpGateway: return "switch.2"
    case .paths: return "point.3.connected.trianglepath.dotted"
    case .runs: return "play.rectangle"
    case .plugins: return "puzzlepiece.extension"
    case .memory: return "brain.head.profile"
    case .evolution: return "arrow.triangle.branch"
    case .gauntlet: return "checkmark.shield"
    case .trust: return "key"
    case .research: return "text.book.closed"
    case .settings: return "gearshape"
    }
  }
}
