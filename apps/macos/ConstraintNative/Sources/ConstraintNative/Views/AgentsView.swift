import SwiftUI

struct AgentsView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(
      title: "Agents",
      systemImage: "terminal",
      subtitle: "Local agents that can be launched inside Constraint Native containment."
    ) {
      QuickLaunchBar()

      if let pendingAgent = store.terminalLaunchPending {
        TerminalSessionCard(agentId: pendingAgent)
      } else if let interactive = store.interactiveSession {
        InteractiveAgentSessionPanel(result: interactive)
      } else if !store.recentAgentSessions.isEmpty {
        RecentProtectedSessionsPanel(sessions: store.visibleAgentSessions, hiddenCount: max(0, store.recentAgentSessions.count - store.visibleAgentSessions.count))
      } else if let result = store.latestAgentRunResult ?? store.hermesRunResult ?? store.codexRunResult {
        AgentSessionPanel(result: result)
      } else {
        EmptyAgentSessionPanel()
      }

      LazyVGrid(columns: [GridItem(.adaptive(minimum: 310), spacing: 12)], spacing: 12) {
        ForEach(store.agents) { agent in
          AgentCard(agent: agent)
        }
      }
    }
    .task {
      await store.refreshAll()
    }
  }
}

private struct RecentProtectedSessionsPanel: View {
  @EnvironmentObject private var store: AppStore
  let sessions: [AgentSession]
  let hiddenCount: Int

  var body: some View {
    CockpitPanel(title: "Recent Protected Sessions", systemImage: "lock.terminal") {
      VStack(spacing: 8) {
        ForEach(sessions) { session in
          SessionSummaryCard(session: session, blastRadius: store.sessionBlastRadii[session.sessionId])
        }
        if hiddenCount > 0 || store.showTechnicalSessionHistory {
          Button {
            store.showTechnicalSessionHistory.toggle()
          } label: {
            Label(store.showTechnicalSessionHistory ? "Hide Technical History" : "Show Technical History (\(hiddenCount))", systemImage: "clock.arrow.circlepath")
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }
      }
    }
    .task(id: sessions.map { "\($0.sessionId):\($0.status)" }.joined(separator: "|")) {
      while store.recentAgentSessions.contains(where: { $0.status == "RUNNING" }) {
        try? await Task.sleep(nanoseconds: 3_000_000_000)
        await store.refreshAll()
      }
    }
  }
}

private struct QuickLaunchBar: View {
  @EnvironmentObject private var store: AppStore
  @State private var showingOptions = false
  @State private var includeEnvFiles = false

  private var selectedAgent: AgentManifest? {
    store.agents.first { $0.agentId == store.selectedSetupAgentId }
  }

  private var launchDisabled: Bool {
    !readiness.canLaunch || store.launchNetworkIssue != nil || store.terminalLaunchPending != nil
  }

  private var readiness: AgentLaunchReadiness {
    guard let selectedAgent else {
      return AgentLaunchReadiness(canLaunch: false, message: "Choose an agent to launch.", repairTitle: nil)
    }
    let preflight = store.agentPreflights[selectedAgent.agentId]
    return AgentLaunchReadiness.evaluate(
      agentName: selectedAgent.name,
      adapter: selectedAgent.adapter,
      containmentMode: preflight?.containmentMode,
      interactiveRunning: store.interactiveRunning
    )
  }

  var body: some View {
    CockpitPanel(title: "Quick Launch", systemImage: "play.circle.fill") {
      VStack(alignment: .leading, spacing: 10) {
        HStack(spacing: 12) {
          Picker("Agent", selection: $store.selectedSetupAgentId) {
            ForEach(store.agents) { agent in
              Text(agent.name).tag(agent.agentId)
            }
          }
          .labelsHidden()
          .frame(minWidth: 180)

          Button {
            // Consent belongs to this click, even if the launch fails or Terminal never opens.
            let agent = store.selectedSetupAgentId
            let workspace = store.agentRunWorkspace
            let network = store.launchNetwork
            let includeOnce = includeEnvFiles
            includeEnvFiles = false
            Task {
              guard agent == store.selectedSetupAgentId, workspace == store.agentRunWorkspace, network == store.launchNetwork else { return }
              await store.launchInteractiveAgent(agent, includeEnvFiles: includeOnce)
            }
          } label: {
            Label(store.interactiveRunning || store.terminalLaunchPending != nil ? "Launching" : "Launch Behind Firewall", systemImage: "play.fill")
              .frame(minWidth: 220)
          }
          .buttonStyle(.borderedProminent)
          .controlSize(.large)
          .tint(FirewallTheme.allowed)
          .disabled(launchDisabled)

          Spacer()
        }

        if store.shouldLaunchInExternalTerminal(store.selectedSetupAgentId) || store.launchNetwork.mode != .terminal {
          LaunchAccessControls(includeEnvFiles: $includeEnvFiles)
            .disabled(store.terminalLaunchPending != nil || store.interactiveRunning)
        }

        if let message = readiness.message {
          HStack(spacing: 8) {
            Label(message, systemImage: readiness.repairTitle == nil ? "info.circle" : "wrench.and.screwdriver")
              .font(.callout)
              .foregroundStyle(readiness.repairTitle == nil ? .secondary : FirewallTheme.quarantined)
            if let repairTitle = readiness.repairTitle, let selectedAgent {
              Button {
                store.selectedSetupAgentId = selectedAgent.agentId
                Task { await store.prepareSelectedAgent() }
              } label: {
                Label(repairTitle, systemImage: "shippingbox")
              }
              .buttonStyle(.bordered)
            }
          }
        }

        HStack(spacing: 4) {
          Text("workspace: \(store.agentRunWorkspace)")
          Text("·")
          Text("policy: \(store.selectedPolicyPresetId)")
          Text("·")
          Button("change") {
            showingOptions.toggle()
          }
          .buttonStyle(.plain)
          .foregroundStyle(FirewallTheme.electric)
          .popover(isPresented: $showingOptions, arrowEdge: .bottom) {
            AgentSetupControls()
              .frame(width: 720)
              .padding()
          }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
      }
    }
    .onChange(of: store.selectedSetupAgentId) { includeEnvFiles = false }
    .onChange(of: store.agentRunWorkspace) { includeEnvFiles = false }
    .onChange(of: store.launchNetwork) { includeEnvFiles = false }
    .onDisappear { includeEnvFiles = false }
  }
}

private struct LaunchAccessControls: View {
  @EnvironmentObject private var store: AppStore
  @Binding var includeEnvFiles: Bool

  private var usesTerminal: Bool {
    store.shouldLaunchInExternalTerminal(store.selectedSetupAgentId)
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 10) {
        Label("Network", systemImage: "network")
          .font(.callout.weight(.medium))
        Picker("Network access", selection: $store.launchNetwork.mode) {
          Text("Use Terminal settings").tag(TerminalNetworkSettings.Mode.terminal)
          Text("Allowed hosts only").tag(TerminalNetworkSettings.Mode.allowlist)
          Text("Offline").tag(TerminalNetworkSettings.Mode.offline)
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .frame(maxWidth: 420)
      }
      if store.launchNetwork.mode == .allowlist && usesTerminal {
        TextField("Allowed hosts", text: $store.launchNetwork.hostText, prompt: Text("api.example.com, login.example.com"))
          .textFieldStyle(.roundedBorder)
          .font(.system(.callout, design: .monospaced))
          .autocorrectionDisabled()
      }
      Group {
        if let issue = store.launchNetworkIssue {
          Label(issue, systemImage: "exclamationmark.triangle")
            .foregroundStyle(FirewallTheme.quarantined)
        } else if store.launchNetwork.mode == .offline {
          Label("Offline blocks direct network access and upstream MCP servers. Cloud models need a connection.", systemImage: "wifi.slash")
            .foregroundStyle(FirewallTheme.amber)
        } else if store.launchNetwork.mode == .allowlist {
          Label("Requires the macOS sandbox. Existing Terminal restrictions still apply.", systemImage: "lock.shield")
            .foregroundStyle(FirewallTheme.accent)
        } else {
          Text("The agent can reach any host unless Terminal sets CNA_EGRESS_ALLOW.")
            .foregroundStyle(.secondary)
        }
      }
      .font(.caption)
      .fixedSize(horizontal: false, vertical: true)

      if usesTerminal {
        Divider().padding(.vertical, 2)
        Toggle("Include .env files for this launch only", isOn: $includeEnvFiles)
          .toggleStyle(.checkbox)
          .font(.callout)
        if includeEnvFiles {
          Label("The agent can read .env and .env.* files. Copies remain in the saved workspace after exit.", systemImage: "exclamationmark.triangle")
            .foregroundStyle(FirewallTheme.quarantined)
            .font(.caption)
        } else {
          Text("By default, the workspace copy excludes .env and .env.* files.")
            .foregroundStyle(.secondary)
            .font(.caption)
        }
      }
    }
  }
}

private struct TerminalSessionCard: View {
  @EnvironmentObject private var store: AppStore
  @State private var pulsing = false
  let agentId: String

  var body: some View {
    CockpitPanel(title: "\(AgentDisplayName.name(agentId)) is launching in Terminal", systemImage: "terminal.fill") {
      HStack(spacing: 12) {
        Circle()
          .fill(FirewallTheme.allowed)
          .frame(width: 10, height: 10)
          .scaleEffect(pulsing ? 1.35 : 0.75)
          .opacity(pulsing ? 0.45 : 1)
          .onAppear {
            withAnimation(.easeInOut(duration: 0.8).repeatForever(autoreverses: true)) {
              pulsing = true
            }
          }
        Text("Waiting for the protected session to register with the runtime...")
          .font(.callout)
          .foregroundStyle(.secondary)
        Spacer()
        Button("Cancel") {
          store.cancelTerminalLaunchPending()
        }
      }
    }
  }
}

private struct SessionSummaryCard: View {
  @EnvironmentObject private var store: AppStore
  let session: AgentSession
  let blastRadius: AgentBlastRadius?

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 12) {
        Label(AgentDisplayName.name(session.agentId), systemImage: icon(for: session.agentId))
          .font(.headline)
          .frame(width: 150, alignment: .leading)
        StatusPill(text: statusLabel(session), tint: statusTint(session))
        VStack(alignment: .leading, spacing: 3) {
          Text(session.sessionId)
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.primary)
          Text("\(startedLabel(session.startedAt)) · \(session.capsulePath)")
            .font(.caption2)
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.middle)
        }
        Spacer()
      }

      if let blastRadius {
        Text(AgentSessionNarrative.summary(for: blastRadius, agentId: session.agentId))
          .font(.callout)
          .foregroundStyle(.primary)
        HStack(spacing: 6) {
          if blastRadius.toolsAllowed > 0 {
            ImpactChip(text: "\(blastRadius.toolsAllowed) allowed", tint: FirewallTheme.allowed)
          }
          if blastRadius.toolsBlocked > 0 {
            ImpactChip(text: "\(blastRadius.toolsBlocked) blocked", tint: FirewallTheme.danger)
          }
          if blastRadius.taintedOutputs > 0 {
            ImpactChip(text: "\(blastRadius.taintedOutputs) quarantined", tint: FirewallTheme.quarantined)
          }
          if blastRadius.signatureStatus.valid {
            ImpactChip(text: "proof verified", tint: FirewallTheme.verified)
          }
        }
      } else if session.status != "RUNNING" {
        Text("Summary is being prepared...")
          .font(.callout)
          .foregroundStyle(.secondary)
      }

      DisclosureGroup("Technical details") {
        Button {
          Task { await store.openSessionProof(session) }
        } label: {
          Label("View Signed Proof Path", systemImage: "signature")
        }
      }
      .font(.caption)
    }
    .padding(10)
    .background(Color.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
  }

  private func icon(for agentId: String) -> String {
    agentId == "hermes" ? "shield.lefthalf.filled" : "terminal"
  }

  private func statusLabel(_ session: AgentSession) -> String {
    switch session.displayStatus ?? "" {
    case "protected": return "Protected"
    case "finished": return "Finished"
    case "failed": return "Needs attention"
    case "detached": return "Detached"
    default:
      if session.status == "COMPLETED" { return "Finished" }
      if session.status == "FAILED" { return "Needs attention" }
      return session.status == "RUNNING" ? "Detached" : session.status.capitalized
    }
  }

  private func statusTint(_ session: AgentSession) -> Color {
    switch session.displayStatus ?? "" {
    case "protected": return FirewallTheme.allowed
    case "finished": return FirewallTheme.verified
    case "failed": return FirewallTheme.danger
    case "detached": return FirewallTheme.gold
    default: return .secondary
    }
  }

  private func startedLabel(_ value: String) -> String {
    guard let date = ISO8601DateFormatter().date(from: value) else { return value }
    return date.formatted(date: .abbreviated, time: .shortened)
  }
}

private struct ImpactChip: View {
  let text: String
  let tint: Color

  var body: some View {
    Text(text)
      .font(.caption2.weight(.semibold))
      .foregroundStyle(tint)
      .padding(.horizontal, 7)
      .padding(.vertical, 3)
      .background(tint.opacity(0.12), in: Capsule())
  }
}

private struct StatusPill: View {
  let text: String
  let tint: Color

  var body: some View {
    Text(text)
      .font(.caption.weight(.semibold))
      .foregroundStyle(tint)
      .padding(.horizontal, 8)
      .padding(.vertical, 4)
      .background(tint.opacity(0.12), in: Capsule())
  }
}

private struct AgentSetupControls: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Protected Workspace", systemImage: "shippingbox") {
      HStack(alignment: .top, spacing: 12) {
        VStack(alignment: .leading, spacing: 6) {
          Text("Workspace")
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
          TextField(
            "Workspace",
            text: Binding(
              get: { store.agentRunWorkspace },
              set: { store.setAgentRunWorkspace($0) }
            )
          )
            .textFieldStyle(.roundedBorder)
            .frame(minWidth: 260)
        }
        VStack(alignment: .leading, spacing: 6) {
          Text("Policy preset")
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
          Picker("Policy preset", selection: $store.selectedPolicyPresetId) {
            ForEach(store.policyPresets) { preset in
              Text(preset.name).tag(preset.presetId)
            }
          }
          .labelsHidden()
          .frame(minWidth: 260)
        }
        Spacer()
        if let preset = store.selectedPolicyPreset {
          VStack(alignment: .leading, spacing: 4) {
            Text(preset.summary)
              .font(.caption)
              .foregroundStyle(.secondary)
              .lineLimit(2)
            Text("Blocks: \(preset.blocks.prefix(3).joined(separator: ", "))")
              .font(.caption2)
              .foregroundStyle(FirewallTheme.quarantined)
              .lineLimit(1)
          }
          .frame(maxWidth: 360, alignment: .leading)
        }
      }
    }
  }
}

private struct AgentCard: View {
  @EnvironmentObject private var store: AppStore
  let agent: AgentManifest

  var body: some View {
    let preflight = store.agentPreflights[agent.agentId]
    let latestProof = preflight?.latestProofPath
    CockpitPanel(title: agent.name, systemImage: "terminal") {
      StatusLine(title: "ready", value: preflight?.executableFound == true ? "executable found" : "setup needed", systemImage: "checkmark.seal", tint: preflight?.executableFound == true ? FirewallTheme.accent : .orange)
      StatusLine(title: "workspace", value: store.agentRunWorkspace, systemImage: "shippingbox", tint: FirewallTheme.accent)
      StatusLine(title: "firewall", value: launchBoundaryLabel(preflight?.containmentMode ?? (preflight?.fullContainmentAvailable == true ? "full" : "mediated")), systemImage: "lock.shield", tint: launchBoundaryTint(preflight?.containmentMode))
      Button {
        store.selectedSetupAgentId = agent.agentId
      } label: {
        Label(store.selectedSetupAgentId == agent.agentId ? "Selected in Quick Launch" : "Use in Quick Launch", systemImage: "target")
      }

      DisclosureGroup("Technical controls") {
      if let preflight {
        StatusLine(title: "id", value: agent.agentId, systemImage: "number", tint: FirewallTheme.electric)
        StatusLine(title: "adapter", value: agent.adapter, systemImage: "point.3.connected.trianglepath.dotted")
        StatusLine(title: "executable", value: agent.executable, systemImage: "apple.terminal")
        StatusLine(title: "gateway", value: agent.mcpGatewayEnabled ? "required" : "off", systemImage: "switch.2", tint: agent.mcpGatewayEnabled ? FirewallTheme.accent : .secondary)
        StatusLine(title: "profile", value: preflight.managedProfilePrepared == true ? "prepared" : "not prepared", systemImage: "shippingbox", tint: preflight.managedProfilePrepared == true ? FirewallTheme.verified : FirewallTheme.quarantined)
        StatusLine(title: "policy", value: preflight.policyPresetInstalled ?? "none", systemImage: "checkmark.shield", tint: preflight.policyPresetInstalled == nil ? FirewallTheme.quarantined : FirewallTheme.accent)
        if let gatewayUrl = preflight.gatewayUrl {
          StatusLine(title: "live gateway", value: preflight.gatewayHealthy == true ? "healthy" : gatewayUrl, systemImage: "dot.radiowaves.left.and.right", tint: preflight.gatewayHealthy == true ? .green : .secondary)
        }
        if let latestProof {
          StatusLine(title: "latest proof", value: latestProof, systemImage: "signature", tint: FirewallTheme.verified)
        } else {
          StatusLine(title: "next", value: preflight.nextAction ?? "prepare", systemImage: "arrow.right.circle", tint: FirewallTheme.gold)
        }
      }
      HStack(alignment: .firstTextBaseline) {
        Button {
          store.selectedSetupAgentId = agent.agentId
          Task { await store.prepareSelectedAgent() }
        } label: {
          Label("Prepare", systemImage: "shippingbox")
        }
        Button {
          store.selectedSetupAgentId = agent.agentId
          Task { await store.installSelectedPolicyPreset() }
        } label: {
          Label("Policy", systemImage: "checkmark.shield")
        }
      }
      HStack {
        Button {
          Task { await store.openLatestAgentProof(agent.agentId) }
        } label: {
          Label("Open Latest Proof", systemImage: "point.3.connected.trianglepath.dotted")
        }
        .disabled(latestProof == nil)
        Button {
          store.selectedSetupAgentId = agent.agentId
          Task {
            await store.openLatestAgentProof(agent.agentId)
            await store.exportSelectedProofReport()
            await store.verifyExportedProofReport()
          }
        } label: {
          Label("Export + Verify", systemImage: "square.and.arrow.up")
        }
        .disabled(latestProof == nil)
      }
      }
    }
  }
}

private struct EmptyAgentSessionPanel: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Launch An Agent", systemImage: "play.circle") {
      Text("No protected sessions yet. Use Quick Launch above to start; technical proof is captured in the background.")
        .foregroundStyle(.secondary)
    }
  }
}

private struct InteractiveAgentSessionPanel: View {
  @EnvironmentObject private var store: AppStore
  let result: InteractiveAgentSessionResult

  private var transcript: String {
    result.output.map(\.text).joined()
  }

  var body: some View {
    CockpitPanel(title: "Protected Agent Session", systemImage: "terminal.fill") {
      HStack {
        StatusLine(title: "agent", value: result.session.agentId, systemImage: "terminal", tint: FirewallTheme.electric)
        StatusLine(title: "status", value: result.session.status == "RUNNING" ? "Protected" : result.session.status, systemImage: "lock.shield", tint: result.session.status == "RUNNING" ? FirewallTheme.allowed : .secondary)
        StatusLine(title: "workspace", value: result.session.capsulePath, systemImage: "shippingbox", tint: FirewallTheme.accent)
      }

      ScrollView {
        Text(transcript.isEmpty ? "Session is starting..." : transcript)
          .font(.system(.body, design: .monospaced))
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(10)
      }
      .frame(minHeight: 260)
      .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))

      HStack {
        TextField("Type to the protected agent", text: $store.interactiveInput)
          .textFieldStyle(.roundedBorder)
          .onSubmit {
            Task { await store.sendInteractiveInput() }
          }
        Button {
          Task { await store.sendInteractiveInput() }
        } label: {
          Label("Send", systemImage: "paperplane.fill")
        }
        .buttonStyle(.borderedProminent)
        .disabled(result.session.status != "RUNNING")
      }

      HStack {
        Button {
          Task { await store.refreshInteractiveSession() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
        Button {
          Task { await store.openLatestAgentProof(result.session.agentId) }
        } label: {
          Label("View Technical Proof", systemImage: "point.3.connected.trianglepath.dotted")
        }
        Button {
          store.openProtectedSessionInTerminal()
        } label: {
          Label("Launch New Terminal Session", systemImage: "macwindow")
        }
        Button(role: .destructive) {
          Task { await store.stopInteractiveSession() }
        } label: {
          Label("Stop Session", systemImage: "stop.fill")
        }
        .disabled(result.session.status != "RUNNING")
      }
    }
    .task(id: result.session.sessionId) {
      while store.interactiveSession?.session.sessionId == result.session.sessionId,
            store.interactiveSession?.session.status == "RUNNING" {
        try? await Task.sleep(nanoseconds: 700_000_000)
        await store.refreshInteractiveSession()
      }
    }
  }
}

private struct AgentSessionPanel: View {
  @EnvironmentObject private var store: AppStore
  let result: AgentRunResult

  var body: some View {
    CockpitPanel(title: "Latest Contained Session", systemImage: "shippingbox") {
      StatusLine(title: "session", value: result.session.sessionId, systemImage: "number", tint: FirewallTheme.electric)
      StatusLine(title: "status", value: result.session.status, systemImage: "checkmark.circle", tint: .green)
      StatusLine(title: "workspace", value: result.session.workspace, systemImage: "folder")
      StatusLine(title: "capsule", value: result.session.capsulePath, systemImage: "shippingbox")
      StatusLine(title: "sandbox", value: result.session.containmentReport?.mode ?? "not reported", systemImage: "lock.shield", tint: result.session.containmentReport?.enforced == true ? .green : .orange)
      if let containment = result.session.containmentReport {
        StatusLine(title: "run boundary", value: readContainmentLabel(containment.readContainment), systemImage: "shield.lefthalf.filled", tint: readContainmentTint(containment.readContainment))
        if !containment.compatibilityGrants.isEmpty {
          StatusLine(title: "compat grants", value: containment.compatibilityGrants.joined(separator: ", "), systemImage: "exclamationmark.shield", tint: FirewallTheme.quarantined)
        }
      } else {
        StatusLine(title: "run boundary", value: "not reported", systemImage: "shield.slash", tint: FirewallTheme.quarantined)
      }

      LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 8)], spacing: 8) {
        MetricTile(title: "allowed tools", value: "\(result.blastRadius.toolsAllowed)", systemImage: "checkmark.circle", tint: .green)
        MetricTile(title: "blocked tools", value: "\(result.blastRadius.toolsBlocked)", systemImage: "hand.raised", tint: .orange)
        MetricTile(title: "writes denied", value: "\(result.blastRadius.writesDenied)", systemImage: "lock.shield", tint: FirewallTheme.danger)
        MetricTile(title: "tainted output", value: "\(result.blastRadius.taintedOutputs)", systemImage: "exclamationmark.shield", tint: FirewallTheme.amber)
      }

      HStack {
        Button {
          Task { await store.openLatestAgentProof(result.session.agentId) }
        } label: {
          Label("Open Proof Path", systemImage: "point.3.connected.trianglepath.dotted")
        }
        Button {
          Task { await store.requestCodexGatewayRun() }
        } label: {
          Label("Run Again", systemImage: "arrow.clockwise")
        }
      }
    }
  }

}
