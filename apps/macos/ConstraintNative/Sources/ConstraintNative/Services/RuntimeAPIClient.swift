import Foundation

struct RuntimeAPIClient {
  var baseURL: URL
  var apiToken: String?

  func health() async throws -> HealthResponse {
    try await get("/health")
  }

  func plugins() async throws -> PluginRegistryResponse {
    try await get("/plugins")
  }

  func approvals() async throws -> [ApprovalRequest] {
    try await get("/approvals")
  }

  func memory() async throws -> [MemoryRecord] {
    try await get("/memory")
  }

  func trustStatus() async throws -> TrustStatus {
    try await get("/trust/status")
  }

  func trustPublicKey() async throws -> VerificationKey {
    try await get("/trust/public-key")
  }

  func verifyProof(path: String) async throws -> ProofVerificationResult {
    try await post("/trust/verify-proof", body: ["path": path])
  }

  func setupStatus() async throws -> SetupStatus {
    try await get("/setup/status")
  }

  func policyBundles() async throws -> [PolicyBundle] {
    try await get("/policy/bundles")
  }

  func policyPresets() async throws -> [PolicyPreset] {
    try await get("/policy/presets")
  }

  func installPolicyPreset(_ presetId: String, agentId: String, workspace: String, confirm: Bool) async throws -> PolicyPresetInstallResult {
    try await post(
      "/policy/presets/\(presetId)/install",
      body: ["agentId": agentId, "workspace": workspace, "confirm": confirm] as [String: Any]
    )
  }

  func exportProofReport(pathKey: String, includeRawJson: Bool = true, outDir: String = ".cna/reports") async throws -> ProofReportResult {
    try await post(
      "/reports/proof",
      body: ["pathKey": pathKey, "includeRawJson": includeRawJson, "outDir": outDir] as [String: Any]
    )
  }

  func paths() async throws -> [PathIndexItem] {
    try await get("/paths")
  }

  func agents() async throws -> [AgentManifest] {
    try await get("/agents")
  }

  func hermesPreflight() async throws -> HermesPreflight {
    try await get("/agents/hermes/preflight")
  }

  func agentPreflight(_ agentId: String) async throws -> AgentPreflight {
    try await get("/agents/\(agentId)/preflight")
  }

  func prepareAgent(_ agentId: String, workspace: String, policyPresetId: String?, confirm: Bool) async throws -> ManagedProfileResult {
    try await post(
      "/agents/\(agentId)/prepare",
      body: compact(["workspace": workspace, "policyPresetId": policyPresetId, "confirm": confirm])
    )
  }

  func runAgent(
    _ agentId: String,
    workspace: String,
    task: String,
    confirm: Bool,
    approvalId: String? = nil,
    useLiveModel: Bool = false,
    canaryDrill: Bool = false
  ) async throws -> AgentRunResult {
    try await post(
      "/agents/\(agentId)/run",
      body: compact([
        "workspace": workspace,
        "task": task,
        "confirm": confirm,
        "approvalId": approvalId,
        "useLiveModel": useLiveModel,
        "canaryDrill": canaryDrill
      ])
    )
  }

  func agentSessions(_ agentId: String) async throws -> [AgentSession] {
    try await get("/agents/\(agentId)/sessions")
  }

  func agentBlastRadius(_ sessionId: String) async throws -> AgentBlastRadius {
    try await get("/agents/sessions/\(sessionId)/blast-radius")
  }

  func startInteractiveAgent(
    _ agentId: String,
    workspace: String,
    task: String,
    useLiveModel: Bool = true,
    canaryDrill: Bool = true
  ) async throws -> InteractiveAgentSessionResult {
    try await post(
      "/agents/\(agentId)/sessions/start",
      body: [
        "workspace": workspace,
        "task": task,
        "useLiveModel": useLiveModel,
        "canaryDrill": canaryDrill,
        "launchedFrom": "app"
      ] as [String: Any]
    )
  }

  func sendInteractiveAgentInput(_ sessionId: String, text: String) async throws -> InteractiveAgentSessionResult {
    try await post("/agents/sessions/\(sessionId)/input", body: ["text": text])
  }

  func interactiveAgentSession(_ sessionId: String) async throws -> InteractiveAgentSessionResult {
    try await get("/agents/sessions/\(sessionId)/interactive")
  }

  func stopInteractiveAgent(_ sessionId: String) async throws -> InteractiveAgentSessionResult {
    try await post("/agents/sessions/\(sessionId)/stop", body: [String: String]())
  }

  func mcpServers() async throws -> [MCPServerManifest] {
    try await get("/mcp/servers")
  }

  func setMCPPolicy(toolId: String, pathPolicies: [String], confirm: Bool) async throws -> MCPToolPolicy {
    let encodedTool = toolId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? toolId
    return try await post("/mcp/tools/\(encodedTool)/policy", body: ["confirm": confirm, "pathPolicies": pathPolicies, "denyNetwork": true] as [String: Any])
  }

  func path(_ pathKey: String) async throws -> ExecutionPath {
    try await get("/paths/\(pathKey)")
  }

  func pathSummary(_ pathKey: String) async throws -> PathSummary {
    try await get("/paths/\(pathKey)/summary")
  }

  func pathOtel(_ pathKey: String) async throws -> OtelExport {
    try await get("/paths/\(pathKey)/otel")
  }

  func showcases() async throws -> [ShowcaseDescriptor] {
    try await get("/showcases")
  }

  func runAgentFirewallShowcase(confirmDemo: Bool, approvalId: String? = nil, resetExisting: Bool = false) async throws -> ShowcaseRunResult {
    try await post(
      "/showcases/agent-firewall/run",
      body: compact(["confirmDemo": confirmDemo, "approvalId": approvalId, "resetExisting": resetExisting])
    )
  }

  func runHermesFirewallDemo(
    confirmDemo: Bool,
    approvalId: String? = nil,
    live: Bool = false,
    fixture: Bool = true,
    workspace: String,
    task: String,
    timeoutSeconds: Int = 120
  ) async throws -> HermesFirewallDemoResult {
    try await post(
      "/demos/hermes-firewall/run",
      body: compact([
        "confirmDemo": confirmDemo,
        "approvalId": approvalId,
        "live": live,
        "fixture": fixture,
        "workspace": workspace,
        "task": task,
        "timeoutSeconds": timeoutSeconds
      ])
    )
  }

  func runGauntlet() async throws -> GauntletRun {
    try await post("/evals/gauntlet", body: ["includeLiveProvider": false, "cases": [String]()] as [String: Any])
  }

  func installPlugin(sourcePath: String) async throws {
    let _: EmptyResponse = try await post("/plugins/install", body: ["sourcePath": sourcePath, "enableAfterInstall": false] as [String: Any])
  }

  func enablePlugin(_ pluginId: String, approvalId: String? = nil, confirm: Bool = false) async throws -> PluginManifest {
    try await post("/plugins/\(pluginId)/enable", body: compact(["approvalId": approvalId, "confirm": confirm]))
  }

  func grantPlugin(_ pluginId: String, scopes: [String], pathPolicies: [String], approvalId: String? = nil, confirm: Bool = false) async throws -> CapabilityGrant {
    try await post("/plugins/\(pluginId)/grant", body: compact(["scopes": scopes, "pathPolicies": pathPolicies, "approvalId": approvalId, "confirm": confirm]))
  }

  func runPluginTool(_ pluginId: String, toolName: String, cwd: String, path: String, grantId: String?, persistMemory: Bool, approvalId: String? = nil, approvalIds: [String] = []) async throws -> BrokerToolResult {
    let body: [String: Any] = compact([
      "cwd": cwd,
      "arguments": ["path": path],
      "capabilityId": grantId,
      "persistMemory": persistMemory,
      "approvalId": approvalId,
      "approvalIds": approvalIds
    ])
    return try await post("/plugins/\(pluginId)/tools/\(toolName)", body: body)
  }

  func disablePlugin(_ pluginId: String) async throws {
    let _: PluginManifest = try await post("/plugins/\(pluginId)/disable", body: [String: String]())
  }

  func resolveApproval(_ approvalId: String, approved: Bool) async throws -> ApprovalRequest {
    try await post("/approvals/\(approvalId)/resolve", body: ["approved": approved])
  }

  func quarantineMemory(_ memoryId: String) async throws -> MemoryRecord {
    try await post("/memory/\(memoryId)/quarantine", body: [String: String]())
  }

  func verifyTrustPath(_ runId: String) async throws -> TrustVerifyResult {
    try await post("/trust/verify-path", body: ["runId": runId])
  }

  func rotateTrust(confirm: Bool) async throws -> TrustStatus {
    try await post("/trust/rotate", body: ["confirm": confirm])
  }

  private func get<T: Decodable>(_ path: String) async throws -> T {
    let (data, response) = try await URLSession.shared.data(for: request(path))
    try validate(response)
    return try JSONDecoder().decode(T.self, from: data)
  }

  private func post<T: Decodable>(_ path: String, body: Any) async throws -> T {
    var request = request(path)
    request.httpMethod = "POST"
    request.addValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try JSONSerialization.data(withJSONObject: body)
    let (data, response) = try await URLSession.shared.data(for: request)
    try validate(response, data: data)
    if data.isEmpty {
      return EmptyResponse() as! T
    }
    return try JSONDecoder().decode(T.self, from: data)
  }

  private func request(_ path: String) -> URLRequest {
    var request = URLRequest(url: baseURL.appending(path: path))
    if let apiToken, !apiToken.isEmpty {
      request.addValue(apiToken, forHTTPHeaderField: "X-CNA-Token")
    }
    return request
  }

  private func validate(_ response: URLResponse, data: Data = Data()) throws {
    if let http = response as? HTTPURLResponse, http.statusCode == 202 {
      throw RuntimeAPIError.approvalRequired(try JSONDecoder().decode(ApprovalRequiredResponse.self, from: data))
    }
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
      throw RuntimeAPIError.badStatus((response as? HTTPURLResponse)?.statusCode ?? -1, responseDetail(from: data))
    }
  }

  private func compact(_ values: [String: Any?]) -> [String: Any] {
    values.reduce(into: [String: Any]()) { partial, item in
      if let value = item.value {
        partial[item.key] = value
      }
    }
  }

  private func responseDetail(from data: Data) -> String? {
    guard !data.isEmpty else { return nil }
    if let object = try? JSONSerialization.jsonObject(with: data),
       let dictionary = object as? [String: Any],
       let detail = dictionary["detail"] {
      if let message = detail as? String {
        return message
      }
      if let json = try? JSONSerialization.data(withJSONObject: detail),
         let message = String(data: json, encoding: .utf8) {
        return message
      }
    }
    return String(data: data, encoding: .utf8)
  }
}

struct EmptyResponse: Decodable {}

enum RuntimeAPIError: Error, LocalizedError {
  case badStatus(Int, String?)
  case approvalRequired(ApprovalRequiredResponse)

  var errorDescription: String? {
    switch self {
    case .badStatus(let status, let detail):
      if let detail, !detail.isEmpty {
        return "Runtime returned HTTP \(status): \(detail)"
      }
      return "Runtime returned HTTP \(status)."
    case .approvalRequired(let response): return response.gate.reason
    }
  }
}
