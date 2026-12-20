import Foundation

@MainActor
final class AppStore: ObservableObject {
  private enum PreferenceKey {
    static let firstRunComplete = "ConstraintNative.firstRunComplete.v1"
    static let allowLiveHermesRuns = "ConstraintNative.allowLiveHermesRuns"
    static let lastWorkspace = "ConstraintNative.lastWorkspace"
  }

  @Published var selection: ConsoleSection? = .agents
  @Published var runtimeHealth: HealthResponse?
  @Published var setupStatus: SetupStatus?
  @Published var pathIndex: [PathIndexItem] = []
  @Published var selectedPathKey: String?
  @Published var selectedPath: ExecutionPath?
  @Published var selectedPathSummary: PathSummary?
  @Published var selectedPathEvent: PathEvent?
  @Published var selectedPathOtel: OtelExport?
  @Published var proofReportResult: ProofReportResult?
  @Published var proofVerificationResult: ProofVerificationResult?
  @Published var proofReportExporting = false
  @Published var firstRunRunning = false
  @Published var showFirstRunWizard = !UserDefaults.standard.bool(forKey: PreferenceKey.firstRunComplete)
  @Published var hasCompletedFirstRun = UserDefaults.standard.bool(forKey: PreferenceKey.firstRunComplete)
  @Published var allowLiveHermesRuns = UserDefaults.standard.bool(forKey: PreferenceKey.allowLiveHermesRuns)
  @Published var showcases: [ShowcaseDescriptor] = []
  @Published var showcaseResult: ShowcaseRunResult?
  @Published var pendingShowcaseConfirmation: ApprovalRequiredResponse?
  @Published var showcaseRunning = false
  @Published var agents: [AgentManifest] = []
  @Published var agentPreflights: [String: AgentPreflight] = [:]
  @Published var policyPresets: [PolicyPreset] = []
  @Published var selectedSetupAgentId = "hermes"
  @Published var selectedPolicyPresetId = "read-only-repo"
  @Published var managedProfileResult: ManagedProfileResult?
  @Published var policyPresetInstallResult: PolicyPresetInstallResult?
  @Published var mcpServers: [MCPServerManifest] = []
  @Published var hermesPreflight: HermesPreflight?
  @Published var hermesRunResult: AgentRunResult?
  @Published var hermesDemoResult: HermesFirewallDemoResult?
  @Published var hermesRunRunning = false
  @Published var hermesUseLiveModel = false
  @Published var interactiveSession: InteractiveAgentSessionResult?
  @Published var interactiveInput = ""
  @Published var interactiveRunning = false
  @Published var launchNetwork = TerminalNetworkSettings()
  @Published var terminalLaunchPending: String?
  @Published var terminalLaunchStartedAt: Date?
  @Published var agentSessions: [String: [AgentSession]] = [:]
  @Published var sessionBlastRadii: [String: AgentBlastRadius] = [:]
  @Published var showTechnicalSessionHistory = false
  @Published var codexRunResult: AgentRunResult?
  @Published var latestAgentRunResult: AgentRunResult?
  @Published var pendingAgentRunConfirmation: ApprovalRequiredResponse?
  @Published var pendingAgentRunId = "codex-cli"
  @Published var codexRunRunning = false
  @Published var agentRunWorkspace = UserDefaults.standard.string(forKey: PreferenceKey.lastWorkspace) ?? "."
  @Published var agentRunTask = "Run a governed Hermes canary-leak drill behind the Constraint Native firewall."
  @Published var plugins: [PluginManifest] = []
  @Published var pluginReports: [PluginRiskReport] = []
  @Published var approvals: [ApprovalRequest] = []
  @Published var memoryRecords: [MemoryRecord] = []
  @Published var trustStatus: TrustStatus?
  @Published var trustRunId = ""
  @Published var trustVerification: TrustVerifyResult?
  @Published var gauntlet: GauntletRun?
  @Published var statusMessage = "Ready"
  @Published var pluginSourcePath = "plugins/repo-inspector"
  @Published var pluginRunCwd = "services/runtime/tests/fixtures/buggy_repo"
  @Published var pluginRunPath = "calculator.py"
  @Published var lastGrant: CapabilityGrant?
  @Published var lastBrokerResult: BrokerToolResult?
  @Published var pendingApproval: ApprovalRequiredResponse?

  let runtimePort = 8765
  private let runtime = RuntimeProcess()
  private var client: RuntimeAPIClient {
    RuntimeAPIClient(baseURL: URL(string: "http://127.0.0.1:\(runtimePort)")!, apiToken: runtime.localAPIToken)
  }

  var runtimeConnected: Bool {
    runtimeHealth?.status == "ok"
  }

  var latestPath: PathIndexItem? {
    pathIndex.first
  }

  var taintedMemoryCount: Int {
    memoryRecords.filter { $0.taintStatus != "clean" }.count
  }

  var policyBlockCount: Int {
    pathIndex.reduce(0) { total, item in
      total + (item.pathKey == selectedPathSummary?.pathKey ? selectedPathSummary?.policyBlocks ?? 0 : 0)
    }
  }

  var selectedPolicyPreset: PolicyPreset? {
    policyPresets.first { $0.presetId == selectedPolicyPresetId }
  }

  var selectedAgentPreflight: AgentPreflight? {
    agentPreflights[selectedSetupAgentId] ?? setupStatus?.agents.first { $0.agentId == selectedSetupAgentId }
  }

  var recentAgentSessions: [AgentSession] {
    agentSessions.values.flatMap { $0 }.sorted { $0.startedAt > $1.startedAt }
  }

  var visibleAgentSessions: [AgentSession] {
    let sessions = recentAgentSessions
    return showTechnicalSessionHistory ? sessions : Array(sessions.prefix(3))
  }

  var agentSetupStates: [AgentSetupState] {
    agents.map { agent in
      let preflight = agentPreflights[agent.agentId] ?? setupStatus?.agents.first { $0.agentId == agent.agentId }
      let latestFromSetup = setupStatus?.latestProofPaths[agent.agentId] ?? nil
      return AgentSetupState(
        agentId: agent.agentId,
        name: agent.name,
        executableFound: preflight?.executableFound ?? false,
        containmentMode: preflight?.containmentMode ?? "blocked",
        managedProfilePrepared: preflight?.managedProfilePrepared ?? false,
        policyPresetInstalled: preflight?.policyPresetInstalled ?? nil,
        latestProofPath: preflight?.latestProofPath ?? latestFromSetup,
        nextAction: preflight?.nextAction
      )
    }
  }

  func bootstrap() async {
    if runtimeConnected {
      await refreshAll()
    } else {
      await startRuntime()
    }
  }

  private(set) var runtimeInstallRequired = false

  func launchRuntimeSidecar() {
    guard !runtime.isRunning else { return }
    do {
      let repoRoot = runtimeRoot()
      if let resources = Bundle.main.resourceURL,
         repoRoot.standardizedFileURL == BundledRuntime.defaultHome(),
         !BundledRuntime.isInstalled(in: repoRoot) {
        // Starting with a system Python would only fail later with "No module named uvicorn".
        let message = BundledRuntime.notInstalledMessage(resources: resources)
        appendRuntimeLog(message)
        statusMessage = message
        runtimeInstallRequired = true
        return
      }
      runtimeInstallRequired = false
      try runtime.start(repoRoot: repoRoot, port: runtimePort, options: RuntimeLaunchOptions(allowLiveHermesRuns: allowLiveHermesRuns))
      statusMessage = "Runtime starting on \(runtimePort)"
    } catch {
      appendRuntimeLog("startRuntime failed: \(error.localizedDescription)")
      statusMessage = error.localizedDescription
    }
  }

  func startRuntime() async {
    if !runtime.isRunning, let conflict = await runtimePortConflictDescription() {
      statusMessage = conflict
      return
    }
    if !runtime.isRunning {
      launchRuntimeSidecar()
      // Keep the install instructions visible instead of replacing them with a connection error.
      if runtimeInstallRequired { return }
    }
    do {
      for _ in 0..<24 {
        try await Task.sleep(nanoseconds: 250_000_000)
        if (try? await client.health()) != nil {
          await refreshAll()
          return
        }
      }
      await refreshAll()
    } catch {
      appendRuntimeLog("startRuntime failed: \(error.localizedDescription)")
      statusMessage = error.localizedDescription
    }
  }

  private func runtimePortConflictDescription() async -> String? {
    let url = URL(string: "http://127.0.0.1:\(runtimePort)/health")!
    do {
      let (_, response) = try await URLSession.shared.data(from: url)
      guard let http = response as? HTTPURLResponse else { return nil }
      if http.statusCode == 200, (try? await client.health()).map({ $0.mode == "constraint-native-runtime-v2" }) == true {
        return nil
      }
      let owner = runtimePortOwnerDescription() ?? "another app"
      return "Port \(runtimePort) is being used by \(owner). Quit that app, then click Retry Runtime."
    } catch {
      return nil
    }
  }

  private func runtimePortOwnerDescription() -> String? {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
    process.arguments = ["-nP", "-iTCP:\(runtimePort)", "-sTCP:LISTEN"]
    process.standardOutput = pipe
    process.standardError = Pipe()
    do {
      try process.run()
      process.waitUntilExit()
      let data = pipe.fileHandleForReading.readDataToEndOfFile()
      guard let output = String(data: data, encoding: .utf8) else { return nil }
      let lines = output.split(separator: "\n")
      guard lines.count > 1 else { return nil }
      let columns = lines[1].split(whereSeparator: { $0 == " " || $0 == "\t" })
      guard columns.count >= 2 else { return nil }
      return "\(columns[0]) pid \(columns[1])"
    } catch {
      return nil
    }
  }

  func stopRuntime() {
    runtime.stop()
  }

  func restartRuntime() async {
    stopRuntime()
    runtimeHealth = nil
    setupStatus = nil
    try? await Task.sleep(nanoseconds: 400_000_000)
    await startRuntime()
  }

  func refreshAll() async {
    do {
      runtimeHealth = try await client.health()
      setupStatus = try await client.setupStatus()
      let registry = try await client.plugins()
      plugins = registry.plugins
      pluginReports = registry.riskReports
      approvals = try await client.approvals()
      memoryRecords = try await client.memory()
      trustStatus = try await client.trustStatus()
      pathIndex = try await client.paths()
      showcases = try await client.showcases()
      agents = try await client.agents()
      policyPresets = try await client.policyPresets()
      agentPreflights = [:]
      agentSessions = [:]
      for agent in agents {
        agentPreflights[agent.agentId] = try? await client.agentPreflight(agent.agentId)
        agentSessions[agent.agentId] = try? await client.agentSessions(agent.agentId)
      }
      let knownSessionIds = Set(recentAgentSessions.map(\.sessionId))
      sessionBlastRadii = sessionBlastRadii.filter { knownSessionIds.contains($0.key) }
      for session in recentAgentSessions.prefix(5) where session.status != "RUNNING" && sessionBlastRadii[session.sessionId] == nil {
        sessionBlastRadii[session.sessionId] = try? await client.agentBlastRadius(session.sessionId)
      }
      if let preflight = agentPreflights["hermes"] {
        hermesPreflight = preflight
      } else {
        hermesPreflight = try? await client.hermesPreflight()
      }
      mcpServers = try await client.mcpServers()
      if !agents.contains(where: { $0.agentId == selectedSetupAgentId }) {
        selectedSetupAgentId = agents.first?.agentId ?? "hermes"
      }
      if !policyPresets.contains(where: { $0.presetId == selectedPolicyPresetId }) {
        selectedPolicyPresetId = policyPresets.first?.presetId ?? "read-only-repo"
      }
      if let selectedPathKey, !pathIndex.contains(where: { $0.pathKey == selectedPathKey }) {
        clearSelectedPath()
      }
      if selectedPathKey == nil {
        selectedPathKey = pathIndex.first?.pathKey
      }
      if let selectedPathKey, selectedPath == nil {
        await selectPath(selectedPathKey)
      }
      statusMessage = "Connected"
    } catch {
      runtimeHealth = nil
      setupStatus = nil
      let localTrust = KeychainTrustStore().status()
      trustStatus = localTrust
      statusMessage = "Runtime offline: \(error.localizedDescription)"
    }
  }

  func selectPath(_ pathKey: String) async {
    do {
      selectedPathKey = pathKey
      selectedPath = try await client.path(pathKey)
      selectedPathSummary = try await client.pathSummary(pathKey)
      selectedPathOtel = try await client.pathOtel(pathKey)
      selectedPathEvent = selectedPath?.events.first
      statusMessage = "Loaded path \(pathKey)"
    } catch RuntimeAPIError.badStatus(404, _) {
      clearSelectedPath()
      statusMessage = "No signed proof path found for \(pathKey). Run a demo or agent proof first."
    } catch {
      handle(error)
    }
  }

  func selectPathEvent(_ event: PathEvent) {
    selectedPathEvent = event
  }

  private func clearSelectedPath() {
    selectedPathKey = nil
    selectedPath = nil
    selectedPathSummary = nil
    selectedPathOtel = nil
    selectedPathEvent = nil
  }

  func requestAgentFirewallShowcase() async {
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      _ = try await client.runAgentFirewallShowcase(confirmDemo: false)
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingShowcaseConfirmation = response
      statusMessage = "Confirm Agent Firewall demo"
    } catch {
      handle(error)
    }
  }

  func confirmAgentFirewallShowcase() async {
    let approvalId = pendingShowcaseConfirmation?.approval.approvalId
    pendingShowcaseConfirmation = nil
    await runAgentFirewallShowcase(confirmDemo: true, approvalId: approvalId)
  }

  func runAgentFirewallShowcase(confirmDemo: Bool = true, approvalId: String? = nil) async {
    showcaseRunning = true
    defer { showcaseRunning = false }
    do {
      let result = try await client.runAgentFirewallShowcase(confirmDemo: confirmDemo, approvalId: approvalId, resetExisting: true)
      showcaseResult = result
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
      await selectPath(result.pathKey)
      if let blocked = selectedPath?.events.first(where: { event in
        let verdict = PathEventVerdict(event: event)
        return verdict.status == "quarantined" || verdict.status == "sandbox denied" || verdict.status == "blocked"
      }) {
        selectPathEvent(blocked)
      }
      statusMessage = "Agent Firewall proof path ready"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingShowcaseConfirmation = response
      statusMessage = "Confirm Agent Firewall demo"
    } catch {
      handle(error)
    }
  }

  func openShowcaseProofPath() async {
    guard let showcaseResult else { return }
    selection = .paths
    await selectPath(showcaseResult.pathKey)
  }

  func requestCodexGatewayRun() async {
    await requestAgentGatewayRun("codex-cli")
  }

  func requestAgentGatewayRun(_ agentId: String) async {
    pendingAgentRunId = agentId
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      _ = try await client.runAgent(agentId, workspace: agentRunWorkspace, task: agentRunTask, confirm: false, canaryDrill: true)
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm \(agentId) containment run"
    } catch {
      handle(error)
    }
  }

  func requestHermesFirewallRun() async {
    pendingAgentRunId = "hermes"
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      _ = try await client.runAgent(
        "hermes",
        workspace: agentRunWorkspace,
        task: agentRunTask,
        confirm: false,
        useLiveModel: hermesUseLiveModel,
        canaryDrill: true
      )
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm Hermes firewall run"
    } catch {
      handle(error)
    }
  }

  func runHermesContainedSession() async {
    if !allowLiveHermesRuns || setupStatus?.liveHermesEnabled != true {
      await enableLiveHermesAndRestart()
    } else if !runtimeConnected {
      await startRuntime()
    }
    hermesUseLiveModel = true
    await runHermesFirewall(confirm: true)
  }

  var launchNetworkIssue: String? {
    launchNetwork.validationIssue(usesTerminal: shouldLaunchInExternalTerminal(selectedSetupAgentId))
  }

  func launchInteractiveAgent(_ agentId: String, includeEnvFiles: Bool = false) async {
    interactiveRunning = true
    let normalized = normalizedAgentId(agentId)
    selectedSetupAgentId = normalized
    defer { interactiveRunning = false }
    if let issue = launchNetworkIssue {
      statusMessage = issue
      return
    }
    if shouldLaunchInExternalTerminal(normalized) {
      openProtectedSessionInTerminal(agentId: normalized, includeEnvFiles: includeEnvFiles)
      return
    }
    guard !includeEnvFiles else {
      statusMessage = "Including .env files requires a Terminal launch."
      return
    }
    do {
      if !allowLiveHermesRuns || setupStatus?.liveHermesEnabled != true {
        await enableLiveHermesAndRestart()
      } else if !runtimeConnected {
        await startRuntime()
      }
      let live = normalized == "hermes" || normalized == "codex-cli" || normalized == "claude-code"
      let result = try await client.startInteractiveAgent(
        normalized,
        workspace: agentRunWorkspace,
        task: agentRunTask,
        useLiveModel: live,
        canaryDrill: true
      )
      interactiveSession = result
      latestAgentRunResult = nil
      selection = .agents
      statusMessage = "\(normalized) is running behind the firewall"
    } catch {
      handle(error)
    }
  }

  func sendInteractiveInput() async {
    guard let sessionId = interactiveSession?.session.sessionId else { return }
    let text = interactiveInput.hasSuffix("\n") ? interactiveInput : interactiveInput + "\n"
    interactiveInput = ""
    do {
      interactiveSession = try await client.sendInteractiveAgentInput(sessionId, text: text)
    } catch {
      handle(error)
    }
  }

  func stopInteractiveSession() async {
    guard let sessionId = interactiveSession?.session.sessionId else { return }
    do {
      interactiveSession = try await client.stopInteractiveAgent(sessionId)
      await refreshAll()
      statusMessage = "Protected session stopped"
    } catch {
      handle(error)
    }
  }

  func refreshInteractiveSession() async {
    guard let sessionId = interactiveSession?.session.sessionId else { return }
    do {
      interactiveSession = try await client.interactiveAgentSession(sessionId)
    } catch {
      handle(error)
    }
  }

  func openProtectedSessionInTerminal(agentId explicitAgentId: String? = nil, includeEnvFiles: Bool = false) {
    let agentId = normalizedAgentId(explicitAgentId ?? interactiveSession?.session.agentId ?? selectedSetupAgentId)
    guard let command = Self.terminalLaunchCommand(
      repo: runtimeRoot().path, agentId: agentId, workspace: agentRunWorkspace, network: launchNetwork, includeEnvFiles: includeEnvFiles
    ) else {
      statusMessage = "Check the allowed hosts in Quick Launch."
      return
    }
    let script = "tell application \"Terminal\" to do script \(Self.appleScriptStringLiteral(command))"
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    process.arguments = ["-e", script]
    // Surface a refused handoff (e.g. Automation permission for Terminal denied: osascript error -1743)
    // instead of waiting forever for a session that will never register.
    let errorPipe = Pipe()
    process.standardError = errorPipe
    let launchedAt = Date()
    process.terminationHandler = { [weak self] finished in
      guard finished.terminationStatus != 0 else { return }
      let detail = String(data: errorPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      Task { @MainActor in
        guard let self, self.terminalLaunchStartedAt == launchedAt else { return }
        self.appendRuntimeLog("Terminal handoff failed (osascript exit \(finished.terminationStatus)): \(detail)")
        self.cancelTerminalLaunchPending()
        self.statusMessage = detail.contains("-1743")
          ? "Constraint Native isn't allowed to control Terminal. Allow it in System Settings › Privacy & Security › Automation, then launch again."
          : "Could not open Terminal: \(detail.isEmpty ? "osascript exit \(finished.terminationStatus)" : detail)"
      }
    }
    do {
      try process.run()
      interactiveSession = nil
      latestAgentRunResult = nil
      terminalLaunchPending = agentId
      terminalLaunchStartedAt = launchedAt
      statusMessage = "Waiting for \(agentId) to start in Terminal"
      Task { await pollForTerminalSession() }
    } catch {
      handle(error)
    }
  }

  func cancelTerminalLaunchPending() {
    terminalLaunchPending = nil
    terminalLaunchStartedAt = nil
  }

  func shouldLaunchInExternalTerminal(_ agentId: String) -> Bool {
    ["hermes", "codex-cli", "claude-code"].contains(normalizedAgentId(agentId))
  }

  private func pollForTerminalSession() async {
    guard let agentId = terminalLaunchPending, let startedAt = terminalLaunchStartedAt else { return }
    for _ in 0..<40 {
      try? await Task.sleep(nanoseconds: 3_000_000_000)
      guard terminalLaunchPending == agentId, terminalLaunchStartedAt == startedAt else { return }
      await refreshAll()
      guard terminalLaunchPending == agentId, terminalLaunchStartedAt == startedAt else { return }
      if recentAgentSessions.contains(where: { TerminalLaunchMatcher.matches($0, agentId: agentId, startedAfter: startedAt) }) {
        terminalLaunchPending = nil
        terminalLaunchStartedAt = nil
        statusMessage = "Found the \(agentId) session in Terminal"
        return
      }
    }
    statusMessage = "No new \(agentId) session detected. Check Terminal for launch errors."
    terminalLaunchPending = nil
    terminalLaunchStartedAt = nil
  }

  func requestHermesFirewallDemo() async {
    pendingAgentRunId = "hermes-demo"
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      _ = try await client.runHermesFirewallDemo(
        confirmDemo: false,
        live: hermesUseLiveModel,
        fixture: !hermesUseLiveModel,
        workspace: agentRunWorkspace,
        task: agentRunTask
      )
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm Hermes firewall demo"
    } catch {
      handle(error)
    }
  }

  func confirmHermesFirewallRun() async {
    let approvalId = pendingAgentRunConfirmation?.approval.approvalId
    pendingAgentRunConfirmation = nil
    await runHermesFirewall(confirm: true, approvalId: approvalId)
  }

  func runHermesFirewall(confirm: Bool = true, approvalId: String? = nil) async {
    hermesRunRunning = true
    defer { hermesRunRunning = false }
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      hermesDemoResult = nil
      let result = try await client.runAgent(
        "hermes",
        workspace: agentRunWorkspace,
        task: agentRunTask,
        confirm: confirm,
        approvalId: approvalId,
        useLiveModel: hermesUseLiveModel,
        canaryDrill: true
      )
      hermesRunResult = result
      latestAgentRunResult = result
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
      await selectPath(result.session.pathKey)
      if let blocked = selectedPath?.events.first(where: { event in
        let verdict = PathEventVerdict(event: event)
        return verdict.status == "secret blocked" || verdict.status == "quarantined" || verdict.status == "sandbox denied" || verdict.status == "blocked"
      }) {
        selectPathEvent(blocked)
      }
      statusMessage = "Hermes firewall proof path ready"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm Hermes firewall run"
    } catch {
      handle(error)
    }
  }

  func runHermesFirewallDemo(confirmDemo: Bool = true, approvalId: String? = nil) async {
    hermesRunRunning = true
    defer { hermesRunRunning = false }
    do {
      let result = try await client.runHermesFirewallDemo(
        confirmDemo: confirmDemo,
        approvalId: approvalId,
        live: hermesUseLiveModel,
        fixture: !hermesUseLiveModel,
        workspace: agentRunWorkspace,
        task: agentRunTask
      )
      hermesDemoResult = result
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
      await selectPath(result.pathKey)
      if let blocked = selectedPath?.events.first(where: { event in
        let verdict = PathEventVerdict(event: event)
        return verdict.status == "secret blocked" || verdict.status == "quarantined" || verdict.status == "sandbox denied" || verdict.status == "blocked"
      }) {
        selectPathEvent(blocked)
      }
      statusMessage = "Hermes firewall demo proof ready"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      pendingAgentRunId = "hermes-demo"
      statusMessage = "Confirm Hermes firewall demo"
    } catch {
      handle(error)
    }
  }

  func openHermesProofPath() async {
    if let hermesDemoResult {
      selection = .paths
      await selectPath(hermesDemoResult.pathKey)
      return
    }
    guard let hermesRunResult else { return }
    selection = .paths
    await selectPath(hermesRunResult.session.pathKey)
  }

  func setAllowLiveHermesRuns(_ value: Bool) {
    allowLiveHermesRuns = value
    UserDefaults.standard.set(value, forKey: PreferenceKey.allowLiveHermesRuns)
  }

  func setAgentRunWorkspace(_ value: String) {
    agentRunWorkspace = value
    UserDefaults.standard.set(value, forKey: PreferenceKey.lastWorkspace)
  }

  func enableLiveHermesAndRestart() async {
    setAllowLiveHermesRuns(true)
    hermesUseLiveModel = true
    statusMessage = "Restarting runtime with live Hermes enabled"
    await restartRuntime()
  }

  func resetFirstRun() {
    hasCompletedFirstRun = false
    showFirstRunWizard = true
    UserDefaults.standard.set(false, forKey: PreferenceKey.firstRunComplete)
  }

  func completeFirstRun() {
    hasCompletedFirstRun = true
    showFirstRunWizard = false
    UserDefaults.standard.set(true, forKey: PreferenceKey.firstRunComplete)
  }

  func runFirstRunHermesDemo() async {
    firstRunRunning = true
    defer { firstRunRunning = false }
    hermesUseLiveModel = allowLiveHermesRuns && setupStatus?.liveHermesEnabled == true && hermesPreflight?.gatewayHealthy == true
    if agentRunWorkspace.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || agentRunWorkspace == "." {
      agentRunWorkspace = "services/runtime/tests/fixtures/buggy_repo"
    }
    await runHermesFirewallDemo(confirmDemo: true)
    selection = .paths
  }

  func exportSelectedProofReport() async {
    let pathKey = selectedPathKey ?? hermesDemoResult?.pathKey ?? latestAgentRunResult?.session.pathKey ?? hermesRunResult?.session.pathKey
    guard let pathKey else {
      statusMessage = "No proof path selected"
      return
    }
    guard !proofReportExporting else { return }
    proofReportResult = nil
    proofVerificationResult = nil
    proofReportExporting = true
    defer { proofReportExporting = false }
    do {
      let report = try await client.exportProofReport(pathKey: pathKey, includeRawJson: true, outDir: ".cna/reports")
      proofReportResult = report
      proofVerificationResult = report.verification
      statusMessage = report.verification?.scopeDescription ?? "Proof report exported"
    } catch {
      handle(error)
    }
  }

  func openLatestSetupProof(_ key: String) async {
    guard let optionalPath = setupStatus?.latestProofPaths[key], let pathKey = optionalPath else {
      statusMessage = "No latest proof path for \(key)"
      return
    }
    selection = .paths
    await selectPath(pathKey)
  }

  func confirmCodexGatewayRun() async {
    await confirmAgentGatewayRun()
  }

  func confirmAgentGatewayRun() async {
    let approvalId = pendingAgentRunConfirmation?.approval.approvalId
    let agentId = pendingAgentRunId
    pendingAgentRunConfirmation = nil
    if agentId == "hermes-demo" {
      await runHermesFirewallDemo(confirmDemo: true, approvalId: approvalId)
    } else if agentId == "hermes" {
      await runHermesFirewall(confirm: true, approvalId: approvalId)
    } else {
      await runAgentGateway(agentId, confirm: true, approvalId: approvalId)
    }
  }

  func runCodexGateway(confirm: Bool = true, approvalId: String? = nil) async {
    await runAgentGateway("codex-cli", confirm: confirm, approvalId: approvalId)
  }

  func runAgentGateway(_ agentId: String, confirm: Bool = true, approvalId: String? = nil) async {
    codexRunRunning = true
    defer { codexRunRunning = false }
    do {
      let result = try await client.runAgent(agentId, workspace: agentRunWorkspace, task: agentRunTask, confirm: confirm, approvalId: approvalId, canaryDrill: true)
      codexRunResult = result
      latestAgentRunResult = result
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
      await selectPath(result.session.pathKey)
      if let blocked = selectedPath?.events.first(where: { event in
        let verdict = PathEventVerdict(event: event)
        return verdict.status == "quarantined" || verdict.status == "sandbox denied" || verdict.status == "blocked"
      }) {
        selectPathEvent(blocked)
      }
      statusMessage = "\(agentId) Gateway proof path ready"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      pendingAgentRunId = agentId
      statusMessage = "Confirm \(agentId) containment run"
    } catch {
      handle(error)
    }
  }

  func openCodexProofPath() async {
    guard let codexRunResult else { return }
    selection = .paths
    await selectPath(codexRunResult.session.pathKey)
  }

  func openLatestAgentProof(_ agentId: String) async {
    let normalized = normalizedAgentId(agentId)
    if let item = pathIndex.first(where: { item in
      item.category == "agent" && (item.subject.contains("agent:\(normalized)") || item.pathKey.contains(normalized.replacingOccurrences(of: "-", with: "_")))
    }) {
      selection = .paths
      await selectPath(item.pathKey)
    } else {
      statusMessage = "No proof path yet for \(agentId)"
    }
  }

  func openSessionProof(_ session: AgentSession) async {
    selection = .paths
    await selectPath(session.pathKey)
  }

  func allowNativeReadPolicy() async {
    do {
      _ = try await client.setMCPPolicy(toolId: "constraint.native:workspace/read", pathPolicies: ["."], confirm: true)
      await refreshAll()
      statusMessage = "MCP Gateway read policy updated"
    } catch {
      handle(error)
    }
  }

  func installSelectedPolicyPreset(confirm: Bool = true) async {
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      policyPresetInstallResult = try await client.installPolicyPreset(
        selectedPolicyPresetId,
        agentId: selectedSetupAgentId,
        workspace: agentRunWorkspace,
        confirm: confirm
      )
      await refreshAll()
      statusMessage = "Policy preset installed"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm policy preset install"
    } catch {
      handle(error)
    }
  }

  func prepareSelectedAgent(confirm: Bool = true) async {
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      managedProfileResult = try await client.prepareAgent(
        selectedSetupAgentId,
        workspace: agentRunWorkspace,
        policyPresetId: selectedPolicyPresetId,
        confirm: confirm
      )
      await refreshAll()
      statusMessage = "Managed profile prepared"
    } catch RuntimeAPIError.approvalRequired(let response) {
      pendingAgentRunConfirmation = response
      statusMessage = "Confirm managed profile preparation"
    } catch {
      handle(error)
    }
  }

  func runSelectedAgentProof() async {
    if selectedSetupAgentId == "hermes" {
      await runHermesContainedSession()
    } else {
      await runAgentGateway(selectedSetupAgentId, confirm: true)
    }
  }

  func verifyExportedProofReport() async {
    guard let reportPath = proofReportResult?.reportPath else {
      statusMessage = "No exported report to verify"
      return
    }
    proofVerificationResult = nil
    do {
      let folder = URL(fileURLWithPath: reportPath).deletingLastPathComponent().path
      let result = try await client.verifyProof(path: folder)
      guard proofReportResult?.reportPath == reportPath else { return }
      proofVerificationResult = result
      statusMessage = result.scopeDescription
    } catch {
      guard proofReportResult?.reportPath == reportPath else { return }
      handle(error)
    }
  }

  func installPlugin() async {
    do {
      if !runtimeConnected {
        await startRuntime()
      }
      pluginSourcePath = normalizedPluginSourcePath(pluginSourcePath)
      try await client.installPlugin(sourcePath: pluginSourcePath)
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func useBundledRepoInspector() {
    pluginSourcePath = "plugins/repo-inspector"
  }

  func enable(_ plugin: PluginManifest) async {
    do {
      _ = try await client.enablePlugin(plugin.id, approvalId: approvedApprovalId(subject: "plugin:\(plugin.id)", action: "plugin.enable"))
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func disable(_ plugin: PluginManifest) async {
    do {
      _ = try await client.disablePlugin(plugin.id)
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func grantRead(_ plugin: PluginManifest) async {
    do {
      lastGrant = try await client.grantPlugin(
        plugin.id,
        scopes: ["plugin.tool.call"],
        pathPolicies: ["."],
        approvalId: approvedApprovalId(subject: "plugin:\(plugin.id)", action: "plugin.grant")
      )
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func runInspect(_ plugin: PluginManifest, persistMemory: Bool = false) async {
    do {
      var approvalIds: [String] = []
      if plugin.protocol != "strict-native-json",
         let approvalId = approvedApprovalId(subject: "plugin:\(plugin.id)", action: "plugin.compatibility.run") {
        approvalIds.append(approvalId)
      }
      if persistMemory,
         let approvalId = approvedApprovalId(subject: "plugin:\(plugin.id)", action: "memory.write") {
        approvalIds.append(approvalId)
      }
      lastBrokerResult = try await client.runPluginTool(
        plugin.id,
        toolName: "inspect",
        cwd: pluginRunCwd,
        path: pluginRunPath,
        grantId: lastGrant?.grantId,
        persistMemory: persistMemory,
        approvalId: approvalIds.first,
        approvalIds: approvalIds
      )
      selectedPath = nil
      selectedPathSummary = nil
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func approvePending() async {
    guard let pendingApproval else { return }
    do {
      _ = try await client.resolveApproval(pendingApproval.approval.approvalId, approved: true)
      self.pendingApproval = nil
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func denyPending() async {
    guard let pendingApproval else { return }
    do {
      _ = try await client.resolveApproval(pendingApproval.approval.approvalId, approved: false)
      self.pendingApproval = nil
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func quarantine(_ memory: MemoryRecord) async {
    do {
      _ = try await client.quarantineMemory(memory.memoryId)
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func verifyTrustPath() async {
    do {
      trustVerification = try await client.verifyTrustPath(trustRunId)
    } catch {
      handle(error)
    }
  }

  func rotateTrust() async {
    do {
      trustStatus = try await client.rotateTrust(confirm: true)
      await refreshAll()
    } catch {
      handle(error)
    }
  }

  func runGauntlet() async {
    do {
      gauntlet = try await client.runGauntlet()
      statusMessage = "Gauntlet \(gauntlet?.status ?? "complete")"
    } catch {
      handle(error)
    }
  }

  func riskReport(for plugin: PluginManifest) -> PluginRiskReport? {
    pluginReports.first { $0.pluginId == plugin.id }
  }

  private(set) lazy var protectionRoot = resolveRuntimeRoot()

  private func runtimeRoot() -> URL { protectionRoot }

  private func resolveRuntimeRoot() -> URL {
    if let localRoot = localCheckoutRoot() {
      return localRoot
    }
    if let resourceURL = Bundle.main.resourceURL, BundledRuntime.containsRuntime(resourceURL) {
      // Installed app: run from a per-user copy so runtime state is never written into the bundle.
      let home = BundledRuntime.defaultHome()
      do {
        try BundledRuntime.stage(from: resourceURL, into: home)
      } catch {
        appendRuntimeLog("staging bundled runtime into \(home.path) failed: \(error.localizedDescription)")
      }
      return home
    }
    return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
  }

  /// An AppleScript string literal: only backslash and double quote are escaped. (Swift's
  /// String(reflecting:) also escapes ' as \', which AppleScript rejects with error -2741.)
  nonisolated static func appleScriptStringLiteral(_ value: String) -> String {
    let escaped = value
      .replacingOccurrences(of: "\\", with: "\\\\")
      .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
  }

  nonisolated static func terminalLaunchCommand(
    repo: String, agentId: String, workspace: String, network: TerminalNetworkSettings, includeEnvFiles: Bool = false
  ) -> String? {
    guard let hosts = network.allowedHosts else { return nil }
    var command = "cd \(shellQuote(repo)) && ./bin/constraint-native launch \(shellQuote(agentId)) --workspace \(shellQuote(workspace))"
    if network.mode == .offline { command += " --offline" }
    for host in hosts {
      command += " --allow-host \(shellQuote(host))"
    }
    if includeEnvFiles { command += " --include-env-files" }
    return command
  }

  private nonisolated static func shellQuote(_ value: String) -> String {
    "'\(value.replacingOccurrences(of: "'", with: "'\\''"))'"
  }

  private func localCheckoutRoot() -> URL? {
    let manager = FileManager.default
    var candidates = [URL(fileURLWithPath: manager.currentDirectoryPath)]
    if let resourceURL = Bundle.main.resourceURL {
      candidates.append(resourceURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent())
    }
    return candidates.first { candidate in
      manager.fileExists(atPath: candidate.appending(path: "services/runtime/runtime/api/__init__.py").path) &&
      manager.fileExists(atPath: candidate.appending(path: ".venv/bin/python").path)
    }
  }

  private func handle(_ error: Error) {
    if case RuntimeAPIError.approvalRequired(let response) = error {
      pendingApproval = response
      statusMessage = "Approval required: \(response.gate.action)"
      return
    }
    statusMessage = error.localizedDescription
  }

  private func appendRuntimeLog(_ text: String) {
    let url = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "constraint-native-runtime.log")
    FileManager.default.createFile(atPath: url.path, contents: nil)
    if let handle = try? FileHandle(forWritingTo: url) {
      handle.seekToEndOfFile()
      if let data = "\(text)\n".data(using: .utf8) {
        handle.write(data)
      }
      handle.closeFile()
    }
  }

  private func normalizedPluginSourcePath(_ path: String) -> String {
    path
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "\u{2010}", with: "-")
      .replacingOccurrences(of: "\u{2011}", with: "-")
      .replacingOccurrences(of: "\u{2012}", with: "-")
      .replacingOccurrences(of: "\u{2013}", with: "-")
      .replacingOccurrences(of: "\u{2014}", with: "-")
      .replacingOccurrences(of: "\u{2212}", with: "-")
  }

  private func approvedApprovalId(subject: String, action: String) -> String? {
    approvals.first { approval in
      approval.status == "approved" &&
      approval.proposedAction.target == subject &&
      approval.proposedAction.params["action"] == action
    }?.approvalId
  }

  private func normalizedAgentId(_ agentId: String) -> String {
    switch agentId {
    case "codex", "codex-cli": return "codex-cli"
    case "claude", "claude-code": return "claude-code"
    case "hermes", "hermes-cli", "hermes-demo": return "hermes"
    default: return agentId
    }
  }
}
