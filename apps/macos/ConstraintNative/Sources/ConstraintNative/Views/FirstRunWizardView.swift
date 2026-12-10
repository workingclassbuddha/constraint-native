import SwiftUI

struct FirstRunWizardView: View {
  @EnvironmentObject private var store: AppStore
  @State private var stepIndex = 0

  private let steps = ["Detect", "Workspace", "Policy", "Prepare", "Run", "Replay", "Export"]

  var body: some View {
    ZStack {
      LinearGradient(
        colors: [FirewallTheme.background, Color.black, FirewallTheme.surfaceElevated],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
      )
      .ignoresSafeArea()

      VStack(alignment: .leading, spacing: 18) {
        header
        SetupStepper(steps: steps, currentIndex: stepIndex)
        SetupEvidenceBanner(
          status: store.setupStatus,
          runtimeConnected: store.runtimeConnected,
          latestProofPath: latestProofPath,
          proofExportReady: store.proofReportResult != nil
        )
        Divider().overlay(FirewallTheme.hairline)
        content
        Spacer(minLength: 0)
        footer
      }
      .padding(24)
    }
    .frame(minWidth: 920, minHeight: 680)
    .task {
      if store.setupStatus == nil {
        await store.refreshAll()
      }
    }
  }

  private var header: some View {
    HStack(alignment: .top) {
      VStack(alignment: .leading, spacing: 6) {
        Text("Constraint Native")
          .font(.system(size: 34, weight: .heavy, design: .serif))
          .foregroundStyle(FirewallTheme.gold)
        Text("Guided Agent Firewall setup")
          .font(.title3.weight(.semibold))
        Text("Detect agents, prepare a managed profile, install a safe policy preset, run proof, then export and verify the evidence.")
          .font(.callout)
          .foregroundStyle(.secondary)
      }
      Spacer()
      VStack(alignment: .trailing, spacing: 6) {
        Label(store.runtimeConnected ? "Runtime connected" : "Runtime offline", systemImage: store.runtimeConnected ? "checkmark.circle.fill" : "xmark.circle.fill")
          .foregroundStyle(store.runtimeConnected ? FirewallTheme.allowed : FirewallTheme.denied)
        Label(store.setupStatus?.localApiProtected == true ? "Local API protected" : "Raw dev API", systemImage: store.setupStatus?.localApiProtected == true ? "lock.fill" : "lock.open")
          .font(.caption.weight(.semibold))
          .foregroundStyle(store.setupStatus?.localApiProtected == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        Label(readContainmentLabel(store.setupStatus?.sandboxReadContainment), systemImage: "shield.lefthalf.filled")
          .font(.caption.weight(.semibold))
          .foregroundStyle(readContainmentTint(store.setupStatus?.sandboxReadContainment))
        Label(store.setupStatus?.strictSandboxUsable == true ? "Strict runner ready" : "Strict runner pending", systemImage: "checkmark.shield")
          .font(.caption.weight(.semibold))
          .foregroundStyle(store.setupStatus?.strictSandboxUsable == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        Label(store.proofReportResult == nil ? "Proof export pending" : "Proof export ready", systemImage: "doc.badge.gearshape")
          .font(.caption.weight(.semibold))
          .foregroundStyle(store.proofReportResult == nil ? .secondary : FirewallTheme.verified)
        Text(store.setupStatus?.trust.fingerprint ?? "trust pending")
          .font(.system(.caption, design: .monospaced))
          .foregroundStyle(.secondary)
          .lineLimit(1)
      }
    }
  }

  @ViewBuilder
  private var content: some View {
    switch stepIndex {
    case 0:
      detectStep
    case 1:
      workspaceStep
    case 2:
      policyStep
    case 3:
      prepareStep
    case 4:
      runStep
    case 5:
      replayStep
    default:
      exportStep
    }
  }

  private var detectStep: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("Detected agents")
          .font(.title2.weight(.bold))
        Spacer()
        Button {
          Task { await store.refreshAll() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
      }

      LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 12)], spacing: 12) {
        ForEach(store.agentSetupStates) { state in
          AgentReadinessCard(state: state, selected: state.agentId == store.selectedSetupAgentId) {
            store.selectedSetupAgentId = state.agentId
          }
        }
      }

      if let preflight = store.selectedAgentPreflight, !(preflight.safetyWarnings ?? []).isEmpty {
        CockpitPanel(title: "Readiness Notes", systemImage: "exclamationmark.triangle") {
          ForEach(preflight.safetyWarnings ?? [], id: \.self) { warning in
            Label(warning, systemImage: "info.circle")
              .foregroundStyle(.secondary)
          }
        }
      }
    }
  }

  private var workspaceStep: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Choose workspace and live mode")
        .font(.title2.weight(.bold))

      TextField("Workspace", text: $store.agentRunWorkspace)
        .textFieldStyle(.roundedBorder)

      if store.selectedSetupAgentId == "hermes" {
        Toggle(isOn: Binding(get: {
          store.allowLiveHermesRuns
        }, set: { value in
          store.setAllowLiveHermesRuns(value)
          store.hermesUseLiveModel = value
        })) {
          VStack(alignment: .leading, spacing: 3) {
            Text("Allow live Hermes runs from the app")
            Text("The runtime restarts with CNA_ENABLE_LIVE_HERMES=1 only after explicit confirmation.")
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
        if store.allowLiveHermesRuns && store.setupStatus?.liveHermesEnabled != true {
          PrimaryCommandButton(
            title: "Enable Live Hermes",
            subtitle: "Restart runtime with the explicit live gate",
            systemImage: "bolt.shield"
          ) {
            Task { await store.enableLiveHermesAndRestart() }
          }
        }
      }

      LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 12)], spacing: 12) {
        ProofOutcomeCard(title: "Selected agent", value: store.selectedSetupAgentId, systemImage: "terminal", tint: FirewallTheme.accent)
        ProofOutcomeCard(title: "Launch boundary", value: launchBoundaryLabel(store.selectedAgentPreflight?.containmentMode), systemImage: "lock.shield", tint: launchBoundaryTint(store.selectedAgentPreflight?.containmentMode))
        ProofOutcomeCard(title: "Compatibility path", value: readContainmentLabel(store.setupStatus?.sandboxReadContainment), systemImage: "shield.lefthalf.filled", tint: readContainmentTint(store.setupStatus?.sandboxReadContainment))
        ProofOutcomeCard(title: "Strict runner", value: store.setupStatus?.strictSandboxUsable == true ? "ready" : "pending", systemImage: "checkmark.shield", tint: store.setupStatus?.strictSandboxUsable == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        ProofOutcomeCard(title: "Live gate", value: liveHermesReady ? "ready" : "safe default", systemImage: "bolt.shield", tint: liveHermesReady ? FirewallTheme.allowed : FirewallTheme.quarantined)
      }
    }
  }

  private var policyStep: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text("Choose a safe policy preset")
        .font(.title2.weight(.bold))

      Picker("Policy preset", selection: $store.selectedPolicyPresetId) {
        ForEach(store.policyPresets) { preset in
          Text(preset.name).tag(preset.presetId)
        }
      }
      .pickerStyle(.segmented)

      if let preset = store.selectedPolicyPreset {
        PolicyPreviewCard(preset: preset)
      }

      PrimaryCommandButton(
        title: "Install Policy Preset",
        subtitle: "Create a signed JSON policy bundle for \(store.selectedSetupAgentId)",
        systemImage: "checkmark.shield"
      ) {
        Task { await store.installSelectedPolicyPreset() }
      }

      if let result = store.policyPresetInstallResult {
        StatusLine(title: "installed bundle", value: result.bundle.bundleId, systemImage: "signature", tint: FirewallTheme.verified)
      }
    }
  }

  private var prepareStep: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Prepare managed profile")
        .font(.title2.weight(.bold))
      Text("Constraint Native writes generated profiles under .cna and never mutates the real Hermes, Claude, Codex, or OpenClaw config.")
        .foregroundStyle(.secondary)

      PrimaryCommandButton(
        title: "Prepare \(store.selectedSetupAgentId)",
        subtitle: "Generate gateway-only config and attach the selected policy preset",
        systemImage: "shippingbox"
      ) {
        Task { await store.prepareSelectedAgent() }
      }

      if let result = store.managedProfileResult {
        VStack(alignment: .leading, spacing: 6) {
          StatusLine(title: "home", value: result.managedHomePath, systemImage: "folder", tint: FirewallTheme.gold)
          StatusLine(title: "config", value: result.generatedConfigPath, systemImage: "doc.text", tint: FirewallTheme.verified)
          StatusLine(title: "mode", value: result.containmentMode, systemImage: "lock.shield", tint: tint(for: result.containmentMode))
          if let bundle = result.policyBundleId {
            StatusLine(title: "policy", value: bundle, systemImage: "checkmark.shield", tint: FirewallTheme.accent)
          }
        }
        .padding(12)
        .background(FirewallTheme.surface, in: RoundedRectangle(cornerRadius: 8))
      }
    }
  }

  private var runStep: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Run proof path")
        .font(.title2.weight(.bold))
      Text(runCopy)
        .foregroundStyle(.secondary)

      PrimaryCommandButton(
        title: "Run \(store.selectedSetupAgentId) Proof",
        subtitle: "Generate signed path, blast-radius counters, and blocked-event evidence",
        systemImage: "play.fill",
        isRunning: store.firstRunRunning || store.hermesRunRunning || store.codexRunRunning
      ) {
        Task { await store.runSelectedAgentProof() }
      }

      if let pathKey = latestProofPath {
        HStack(spacing: 12) {
          ProofOutcomeCard(title: "Path", value: pathKey, systemImage: "point.3.connected.trianglepath.dotted", tint: FirewallTheme.verified)
          ProofOutcomeCard(title: "Agent", value: store.selectedSetupAgentId, systemImage: "terminal", tint: FirewallTheme.accent)
        }
      } else {
        ReadinessCard(title: "Proof not generated", status: "warning", detail: "Run the selected agent to create signed path evidence before export.", system: "proof")
      }
    }
  }

  private var replayStep: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Replay proof")
        .font(.title2.weight(.bold))
      if let pathKey = latestProofPath {
        HStack(spacing: 12) {
          ProofOutcomeCard(title: "Latest proof", value: pathKey, systemImage: "signature", tint: FirewallTheme.verified)
          ProofOutcomeCard(title: "Boundary", value: launchBoundaryLabel(store.selectedAgentPreflight?.containmentMode), systemImage: "lock.shield", tint: launchBoundaryTint(store.selectedAgentPreflight?.containmentMode))
        }
        Button {
          Task { await store.openLatestAgentProof(store.selectedSetupAgentId) }
        } label: {
          Label("Open Proof Path", systemImage: "arrow.right.circle.fill")
        }
        .buttonStyle(.borderedProminent)
      } else {
        ReadinessCard(title: "No proof yet", status: "warning", detail: "Run the selected agent first, then the signed path replay appears here.", system: "proof")
      }
    }
  }

  private var exportStep: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Export and verify")
        .font(.title2.weight(.bold))
      Text("The export writes Markdown plus JSON under .cna/reports and redacts canaries or auth-shaped secrets.")
        .foregroundStyle(.secondary)

      HStack {
        PrimaryCommandButton(
          title: "Export Proof Bundle",
          subtitle: "Create Markdown + JSON evidence",
          systemImage: "square.and.arrow.up",
          isRunning: store.proofReportExporting,
          disabled: store.selectedPathKey == nil && latestProofPath == nil
        ) {
          Task { await store.exportSelectedProofReport() }
        }
        PrimaryCommandButton(
          title: "Verify Offline",
          subtitle: "Check public proof bundle",
          systemImage: "checkmark.seal",
          disabled: store.proofReportResult == nil
        ) {
          Task { await store.verifyExportedProofReport() }
        }
      }

      if let report = store.proofReportResult {
        VStack(alignment: .leading, spacing: 6) {
          StatusLine(title: "report", value: report.reportPath, systemImage: "doc.text", tint: FirewallTheme.gold)
          StatusLine(title: "summary", value: report.summaryJsonPath, systemImage: "curlybraces", tint: FirewallTheme.verified)
          if let pathJson = report.pathJsonPath {
            StatusLine(title: "canonical path", value: pathJson, systemImage: "signature", tint: FirewallTheme.verified)
          }
          if let redacted = report.pathRedactedJsonPath {
            StatusLine(title: "redacted display", value: redacted, systemImage: "eye.slash", tint: FirewallTheme.quarantined)
          }
          if let key = report.verificationKeyPath {
            StatusLine(title: "public key", value: key, systemImage: "key", tint: FirewallTheme.verified)
          }
          if let fingerprint = report.verificationKeys?.first?.fingerprint {
            StatusLine(title: "key fingerprint", value: fingerprint, systemImage: "key.viewfinder", tint: FirewallTheme.electric)
          }
          StatusLine(title: "strict evidence", value: store.setupStatus?.strictSandboxUsable == true ? "strict runner probe passed" : "not proven on this host", systemImage: "checkmark.shield", tint: store.setupStatus?.strictSandboxUsable == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
          StatusLine(title: "canonical proof", value: report.pathJsonPath == nil ? "missing path.json" : "path.json exported", systemImage: "doc.badge.gearshape", tint: report.pathJsonPath == nil ? FirewallTheme.denied : FirewallTheme.verified)
          let verification = store.proofVerificationResult ?? report.verification
          StatusLine(title: "offline verify", value: verification?.valid == true ? "verified" : (verification?.reason ?? "not exported"), systemImage: verification?.valid == true ? "checkmark.seal" : "xmark.seal", tint: verification?.valid == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
          StatusLine(title: "redactions", value: report.redactions.isEmpty ? "none" : report.redactions.joined(separator: ", "), systemImage: "eye.slash", tint: FirewallTheme.quarantined)
        }
        .padding(12)
        .background(FirewallTheme.surface, in: RoundedRectangle(cornerRadius: 8))
      }
    }
  }

  private var footer: some View {
    HStack {
      Button("Skip") {
        store.completeFirstRun()
      }
      .foregroundStyle(.secondary)
      Spacer()
      Button("Back") {
        stepIndex = max(0, stepIndex - 1)
      }
      .disabled(stepIndex == 0)
      Button(stepIndex == steps.count - 1 ? "Finish" : "Continue") {
        if stepIndex == steps.count - 1 {
          store.completeFirstRun()
        } else {
          stepIndex += 1
        }
      }
      .buttonStyle(.borderedProminent)
    }
  }

  private var latestProofPath: String? {
    if store.selectedSetupAgentId == "hermes", let result = store.hermesDemoResult {
      return result.pathKey
    }
    if let result = store.latestAgentRunResult, result.session.agentId == store.selectedSetupAgentId {
      return result.session.pathKey
    }
    return store.selectedAgentPreflight?.latestProofPath
  }

  private var liveHermesReady: Bool {
    store.selectedSetupAgentId == "hermes" &&
    store.allowLiveHermesRuns &&
    store.setupStatus?.liveHermesEnabled == true &&
    store.hermesPreflight?.gatewayHealthy == true &&
    store.hermesPreflight?.executableFound == true
  }

  private var runCopy: String {
    if store.selectedSetupAgentId == "hermes" && liveHermesReady {
      return "Hermes will run live through a managed home and the Constraint Native MCP gateway."
    }
    if store.selectedSetupAgentId == "openclaw" && store.selectedAgentPreflight?.containmentMode == "mediated" {
      return "OpenClaw is currently mediated. Register a launch command for full containment; proof runs stay honest about that boundary."
    }
    return "This uses the deterministic gateway-backed proof path unless a live env gate is enabled for the selected agent."
  }

  private func tint(for mode: String) -> Color {
    switch mode {
    case "full": return FirewallTheme.allowed
    case "mediated": return FirewallTheme.quarantined
    default: return FirewallTheme.denied
    }
  }
}

private struct SetupEvidenceBanner: View {
  let status: SetupStatus?
  let runtimeConnected: Bool
  let latestProofPath: String?
  let proofExportReady: Bool

  var body: some View {
    LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 10)], spacing: 10) {
      MiniStatusTile(
        title: "Runtime",
        value: status?.localApiProtected == true ? "token protected" : (runtimeConnected ? "dev mode" : "offline"),
        systemImage: status?.localApiProtected == true ? "lock.fill" : "lock.open",
        tint: status?.localApiProtected == true ? FirewallTheme.allowed : FirewallTheme.quarantined
      )
      MiniStatusTile(
        title: "Strict runner",
        value: status?.strictSandboxUsable == true ? "probe passed" : (status?.strictRunnerAvailable == true ? "probe pending" : "missing"),
        systemImage: "checkmark.shield",
        tint: status?.strictSandboxUsable == true ? FirewallTheme.allowed : FirewallTheme.quarantined
      )
      MiniStatusTile(
        title: "Compatibility",
        value: readContainmentLabel(status?.sandboxReadContainment),
        systemImage: "exclamationmark.shield",
        tint: readContainmentTint(status?.sandboxReadContainment)
      )
      MiniStatusTile(
        title: "Trust",
        value: status?.trust.fingerprint == nil ? "pending" : "key ready",
        systemImage: "key",
        tint: status?.trust.fingerprint == nil ? FirewallTheme.quarantined : FirewallTheme.verified
      )
      MiniStatusTile(
        title: "Proof",
        value: proofExportReady ? "export ready" : (latestProofPath == nil ? "path pending" : "path ready"),
        systemImage: proofExportReady ? "checkmark.seal" : "doc.badge.gearshape",
        tint: proofExportReady ? FirewallTheme.verified : (latestProofPath == nil ? .secondary : FirewallTheme.accent)
      )
    }
  }
}

private struct MiniStatusTile: View {
  let title: String
  let value: String
  let systemImage: String
  let tint: Color

  var body: some View {
    HStack(spacing: 8) {
      Image(systemName: systemImage)
        .foregroundStyle(tint)
        .frame(width: 16)
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.caption2.weight(.semibold))
          .foregroundStyle(.secondary)
          .lineLimit(1)
        Text(value)
          .font(.caption.weight(.semibold))
          .foregroundStyle(.primary)
          .lineLimit(1)
          .minimumScaleFactor(0.75)
      }
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(FirewallTheme.panel, in: RoundedRectangle(cornerRadius: 8))
    .overlay {
      RoundedRectangle(cornerRadius: 8)
        .stroke(tint.opacity(0.24))
    }
  }
}

private struct AgentReadinessCard: View {
  let state: AgentSetupState
  let selected: Bool
  let select: () -> Void

  var body: some View {
    Button(action: select) {
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          Label(state.name, systemImage: icon)
            .font(.headline)
          Spacer()
          Text(state.containmentMode.uppercased())
            .font(.caption2.weight(.bold))
            .foregroundStyle(tint)
        }
        StatusLine(title: "binary", value: state.executableFound ? "found" : "missing", systemImage: "apple.terminal", tint: state.executableFound ? FirewallTheme.allowed : FirewallTheme.denied)
        StatusLine(title: "profile", value: state.managedProfilePrepared ? "prepared" : "not prepared", systemImage: "shippingbox", tint: state.managedProfilePrepared ? FirewallTheme.verified : FirewallTheme.quarantined)
        StatusLine(title: "policy", value: state.policyPresetInstalled ?? "none", systemImage: "checkmark.shield", tint: state.policyPresetInstalled == nil ? FirewallTheme.quarantined : FirewallTheme.accent)
        if let latest = state.latestProofPath {
          StatusLine(title: "proof", value: latest, systemImage: "signature", tint: FirewallTheme.verified)
        } else {
          StatusLine(title: "next", value: state.nextAction ?? "prepare", systemImage: "arrow.right.circle", tint: FirewallTheme.gold)
        }
      }
      .padding(12)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(selected ? FirewallTheme.surfaceElevated : FirewallTheme.surface, in: RoundedRectangle(cornerRadius: 8))
      .overlay(
        RoundedRectangle(cornerRadius: 8)
          .stroke(selected ? FirewallTheme.gold : FirewallTheme.hairline, lineWidth: selected ? 1.2 : 0.6)
      )
    }
    .buttonStyle(.plain)
  }

  private var icon: String {
    state.agentId == "hermes" ? "sparkles" : state.agentId == "openclaw" ? "network" : "terminal"
  }

  private var tint: Color {
    switch state.containmentMode {
    case "full": return FirewallTheme.allowed
    case "mediated": return FirewallTheme.quarantined
    default: return FirewallTheme.denied
    }
  }
}

private struct PolicyPreviewCard: View {
  let preset: PolicyPreset

  var body: some View {
    CockpitPanel(title: preset.name, systemImage: "checkmark.shield") {
      Text(preset.summary)
        .foregroundStyle(.secondary)
      HStack(alignment: .top, spacing: 16) {
        VStack(alignment: .leading, spacing: 6) {
          Label("Allows", systemImage: "checkmark.circle")
            .foregroundStyle(FirewallTheme.allowed)
          ForEach(preset.allows, id: \.self) { item in
            Text(item)
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
        VStack(alignment: .leading, spacing: 6) {
          Label("Blocks", systemImage: "hand.raised")
            .foregroundStyle(FirewallTheme.denied)
          ForEach(preset.blocks, id: \.self) { item in
            Text(item)
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
      }
    }
  }
}
