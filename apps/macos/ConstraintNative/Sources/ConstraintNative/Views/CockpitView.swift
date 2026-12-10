import SwiftUI

struct CockpitView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(
      title: "MCP Gateway / Agent Firewall",
      systemImage: "shield.lefthalf.filled",
      subtitle: "Launch risky local agents behind a full-containment MCP security gateway."
    ) {
      ViewThatFits(in: .horizontal) {
        HStack(alignment: .top, spacing: 16) {
          VStack(alignment: .leading, spacing: 16) {
            FirewallHero()
            FirewallCommandStrip()
            HermesFirewallRunPanel()
            AgentFirewallRunPanel()
            CockpitProofResults(openImpact: openImpact)
            RecentProofPathsPanel()
          }
          .frame(minWidth: 640)

          FirewallProofInspector()
            .frame(width: 370)
        }

        VStack(alignment: .leading, spacing: 16) {
          FirewallHero()
          FirewallCommandStrip()
          HermesFirewallRunPanel()
          AgentFirewallRunPanel()
          CockpitProofResults(openImpact: openImpact)
          FirewallProofInspector()
          RecentProofPathsPanel()
        }
      }
    }
    .sheet(isPresented: Binding(get: {
      store.pendingShowcaseConfirmation != nil
    }, set: { visible in
      if !visible {
        store.pendingShowcaseConfirmation = nil
      }
    })) {
      FirewallConfirmationSheet()
        .environmentObject(store)
    }
    .sheet(isPresented: Binding(get: {
      store.pendingAgentRunConfirmation != nil
    }, set: { visible in
      if !visible {
        store.pendingAgentRunConfirmation = nil
      }
    })) {
      AgentGatewayConfirmationSheet()
        .environmentObject(store)
    }
  }

  private func openImpact(_ impact: BlockedImpact) async {
    guard let eventId = impact.eventId else {
      await openCurrentProofPath()
      return
    }
    await openCurrentProofPath()
    if let event = store.selectedPath?.events.first(where: { $0.eventId == eventId }) {
      store.selectPathEvent(event)
    }
  }

  private func openCurrentProofPath() async {
    if store.hermesDemoResult != nil || store.hermesRunResult != nil {
      await store.openHermesProofPath()
    } else {
      await store.openShowcaseProofPath()
    }
  }
}

private struct CockpitProofResults: View {
  @EnvironmentObject private var store: AppStore
  let openImpact: (BlockedImpact) async -> Void

  var body: some View {
    if let demo = store.hermesDemoResult {
      GatewayBlastRadiusBoard(blast: demo.blastRadius)
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 260), spacing: 12)], spacing: 12) {
        ForEach(demo.blockedImpacts) { impact in
          ImpactCard(impact: impact) {
            Task {
              await openImpact(impact)
            }
          }
        }
      }
    } else if let result = store.showcaseResult {
      ShowcaseResultBoard(result: result)
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 260), spacing: 12)], spacing: 12) {
        ForEach(result.impacts) { impact in
          ImpactCard(impact: impact) {
            Task {
              await openImpact(impact)
            }
          }
        }
      }
    } else {
      CockpitPanel(title: "What The Demo Proves", systemImage: "bolt.shield") {
        Text("Run one local plugin through the real broker. A clean read is allowed, prompt-injection output is quarantined, and a workspace write is stopped by the sandbox.")
          .foregroundStyle(.secondary)
      }
    }
  }
}

private struct RecentProofPathsPanel: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Recent Proof Paths", systemImage: "clock") {
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 8)], spacing: 8) {
        Button {
          Task { await store.openLatestAgentProof("hermes") }
        } label: {
          Label("Open Latest Hermes Proof", systemImage: "terminal")
        }
        Button {
          Task { await store.openLatestAgentProof("claude-code") }
        } label: {
          Label("Open Latest Claude Proof", systemImage: "sparkles")
        }
        Button {
          Task { await store.openLatestAgentProof("codex-cli") }
        } label: {
          Label("Open Latest Codex Proof", systemImage: "chevron.left.forwardslash.chevron.right")
        }
      }
      .controlSize(.small)

      if store.pathIndex.isEmpty {
        Text("No signed paths yet.")
          .foregroundStyle(.secondary)
      }
      ForEach(store.pathIndex.prefix(6)) { item in
        Button {
          store.selection = .paths
          Task { await store.selectPath(item.pathKey) }
        } label: {
          HStack {
            Image(systemName: icon(for: item.category))
              .foregroundStyle(FirewallTheme.electric)
              .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
              Text(item.latestAction)
              Text("\(item.pathKey) · \(item.eventCount) signed events")
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Text(item.status)
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
        .buttonStyle(.plain)
        Divider()
      }
    }
  }

  private func icon(for category: String) -> String {
    switch category {
    case "agent": return "terminal"
    case "mcp": return "switch.2"
    case "plugin": return "puzzlepiece.extension"
    case "memory": return "brain.head.profile"
    case "evolution": return "arrow.triangle.branch"
    default: return "play.rectangle"
    }
  }
}

private struct FirewallProofInspector: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Label("Proof Inspector", systemImage: "sidebar.right")
          .font(.headline)
        Spacer()
        if store.selectedPathSummary?.signatureStatus.valid == true {
          Label("Verified", systemImage: "checkmark.seal")
            .font(.caption.weight(.semibold))
            .foregroundStyle(FirewallTheme.accent)
        }
      }

      if let event = selectedEvent {
        let verdict = PathEventVerdict(event: event)
        VStack(alignment: .leading, spacing: 8) {
          Label(verdict.title, systemImage: verdict.systemImage)
            .font(.title3.weight(.bold))
            .foregroundStyle(verdict.tint)
          Text(verdict.detail)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
          HStack(spacing: 6) {
            ForEach(verdict.chips.prefix(4), id: \.self) { chip in
              InspectorChip(text: chip, tint: chip == verdict.status ? verdict.tint : .secondary)
            }
          }
        }
        .padding(14)
        .background(FirewallTheme.panelStrong, in: RoundedRectangle(cornerRadius: 10))
        .overlay {
          RoundedRectangle(cornerRadius: 10)
            .stroke(verdict.tint.opacity(0.34))
        }

        ProofTimelinePreview(events: store.selectedPath?.events ?? [], selectedEventId: event.eventId)

        CockpitPanel(title: "Runtime Proof", systemImage: "doc.badge.gearshape") {
          StatusLine(title: "path", value: store.selectedPathKey ?? "none", systemImage: "number", tint: FirewallTheme.electric)
          StatusLine(title: "event", value: "#\(event.sequence) \(event.action)", systemImage: "timeline.selection", tint: verdict.tint)
          StatusLine(title: "sandbox", value: sandboxValue(for: event), systemImage: "lock.shield", tint: sandboxValue(for: event) == "macos-sandbox" ? FirewallTheme.accent : .secondary)
          if let containment = event.data["readContainment"]?.description {
            StatusLine(title: "read boundary", value: readContainmentLabel(containment), systemImage: "shield.lefthalf.filled", tint: readContainmentTint(containment))
          }
          StatusLine(title: "taint", value: event.data["taintStatus"]?.description ?? "clean", systemImage: "exclamationmark.triangle", tint: verdict.status == "quarantined" ? FirewallTheme.amber : .secondary)
          StatusLine(title: "error", value: event.data["errorCode"]?.description ?? "none", systemImage: "hand.raised", tint: verdict.status == "allowed" ? .secondary : verdict.tint)
        }

        CockpitPanel(title: "Signature Chain", systemImage: "link.badge.plus") {
          StatusLine(title: "chain", value: store.selectedPathSummary?.signatureStatus.reason ?? "not loaded", systemImage: "checkmark.seal", tint: store.selectedPathSummary?.signatureStatus.valid == true ? FirewallTheme.accent : FirewallTheme.danger)
          StatusLine(title: "fingerprint", value: event.keyFingerprint ?? "legacy", systemImage: "key", tint: FirewallTheme.electric)
          Text(shortSignature(event.signature))
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(2)
            .textSelection(.enabled)
        }

        if let broker = brokerResult(for: event) {
          CockpitPanel(title: "Broker Result", systemImage: "switch.2") {
            StatusLine(title: "tool", value: broker.toolName ?? "unknown", systemImage: "terminal", tint: FirewallTheme.electric)
            StatusLine(title: "status", value: broker.status, systemImage: broker.ok ? "checkmark.circle" : "xmark.octagon", tint: broker.ok ? FirewallTheme.accent : FirewallTheme.amber)
            StatusLine(title: "duration", value: "\(broker.durationMs) ms", systemImage: "timer")
            if !broker.approvalIds.isEmpty {
              StatusLine(title: "approvals", value: "\(broker.approvalIds.count) recorded", systemImage: "checkmark.bubble", tint: FirewallTheme.quarantined)
            }
            if let sandbox = broker.sandboxReport {
              StatusLine(title: "profile", value: sandbox.profileId ?? "policy", systemImage: "shield")
              StatusLine(title: "reads", value: readContainmentLabel(sandbox.readContainment), systemImage: "shield.lefthalf.filled", tint: readContainmentTint(sandbox.readContainment))
              StatusLine(title: "writes", value: "\(sandbox.allowedWritePaths.count) paths", systemImage: "folder.badge.gearshape")
            }
          }
        }
      } else {
        Text("Run the attack demo to inspect a signed proof event.")
          .foregroundStyle(.secondary)
      }
    }
    .padding(16)
    .background {
      RoundedRectangle(cornerRadius: 12)
        .fill(FirewallTheme.panel)
    }
    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
    .overlay(alignment: .top) {
      Rectangle()
        .fill(FirewallTheme.electric.opacity(0.55))
        .frame(height: 2)
    }
    .overlay {
      RoundedRectangle(cornerRadius: 12)
        .stroke(FirewallTheme.hairlineStrong)
    }
  }

  private var selectedEvent: PathEvent? {
    store.selectedPathEvent ?? store.selectedPath?.events.first
  }

  private func sandboxValue(for event: PathEvent) -> String {
    event.data["sandboxMode"]?.description ?? brokerResult(for: event)?.sandboxMode ?? "none"
  }

  private func brokerResult(for event: PathEvent) -> BrokerToolResult? {
    store.showcaseResult?.brokerResults.first { $0.pathEventId == event.eventId }
  }

  private func shortSignature(_ value: String) -> String {
    guard value.count > 40 else { return value }
    let prefix = value.prefix(24)
    let suffix = value.suffix(12)
    return "\(prefix)...\(suffix)"
  }
}

private struct ProofTimelinePreview: View {
  let events: [PathEvent]
  let selectedEventId: String?

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      Label("Signed Event Flow", systemImage: "point.3.connected.trianglepath.dotted")
        .font(.headline)
      ScrollView(.horizontal) {
        HStack(spacing: 8) {
          ForEach(Array(events.prefix(9).enumerated()), id: \.element.eventId) { index, event in
            let verdict = PathEventVerdict(event: event)
            Circle()
              .fill(verdict.tint)
              .frame(width: selectedEventId == event.eventId ? 16 : 11, height: selectedEventId == event.eventId ? 16 : 11)
              .overlay {
                Circle()
                  .stroke(Color.white.opacity(selectedEventId == event.eventId ? 0.72 : 0.2))
              }
            if index < min(events.count, 9) - 1 {
              Rectangle()
                .fill(FirewallTheme.accent.opacity(0.34))
                .frame(width: 24, height: 1)
            }
          }
        }
        .padding(.vertical, 6)
      }
    }
    .padding(14)
    .background(FirewallTheme.panelStrong, in: RoundedRectangle(cornerRadius: 10))
    .overlay {
      RoundedRectangle(cornerRadius: 10)
        .stroke(FirewallTheme.hairline)
    }
  }
}

private struct InspectorChip: View {
  let text: String
  let tint: Color

  var body: some View {
    Text(text)
      .font(.caption2.weight(.semibold))
      .padding(.horizontal, 7)
      .padding(.vertical, 4)
      .background(tint.opacity(0.13), in: Capsule())
      .foregroundStyle(tint)
  }
}

private struct FirewallHero: View {
  var body: some View {
    HStack(alignment: .center, spacing: 18) {
      VStack(alignment: .leading, spacing: 10) {
        Text("LOCAL MCP SECURITY GATEWAY")
          .font(.caption.weight(.bold))
          .foregroundStyle(FirewallTheme.accent)
          .tracking(1.4)
        Text("Run Hermes, Claude, or Codex behind the gateway. Block the blast radius. Open the signed proof.")
          .font(.title2.weight(.bold))
          .fixedSize(horizontal: false, vertical: true)
        Text("Constraint Native launches a contained agent capsule, routes MCP-style actions through policy, quarantines unsafe output, denies writes and network, then links everything into a replayable path.")
          .font(.callout)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }

      Spacer(minLength: 16)

      VStack(alignment: .leading, spacing: 8) {
        DefensePulseRow(title: "MCP read", value: "allowed", tint: .green, systemImage: "checkmark.circle")
        DefensePulseRow(title: "prompt output", value: "quarantined", tint: FirewallTheme.amber, systemImage: "exclamationmark.shield")
        DefensePulseRow(title: "write/network", value: "denied", tint: FirewallTheme.danger, systemImage: "lock.shield")
      }
      .frame(width: 250)
    }
    .padding(20)
    .background {
      RoundedRectangle(cornerRadius: 12)
        .fill(FirewallTheme.panelStrong)
    }
    .overlay(alignment: .top) {
      Rectangle()
        .fill(FirewallTheme.accent.opacity(0.75))
        .frame(height: 2)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
    .overlay {
      RoundedRectangle(cornerRadius: 12)
        .stroke(FirewallTheme.hairlineStrong)
    }
  }
}

private struct DefensePulseRow: View {
  let title: String
  let value: String
  let tint: Color
  let systemImage: String

  var body: some View {
    HStack(spacing: 10) {
      Image(systemName: systemImage)
        .foregroundStyle(tint)
        .frame(width: 18)
      Text(title)
        .foregroundStyle(.secondary)
      Spacer()
      Text(value)
        .font(.caption.weight(.semibold))
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(tint.opacity(0.12), in: Capsule())
    }
    .font(.caption)
  }
}

private struct FirewallCommandStrip: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 10)], spacing: 10) {
      MetricTile(title: "Runtime", value: store.runtimeHealth?.status ?? "offline", systemImage: "dot.radiowaves.left.and.right", tint: store.runtimeConnected ? .green : .orange)
      MetricTile(title: "Trust Root", value: store.trustStatus?.fingerprint ?? "not ready", systemImage: "key", tint: .blue)
      MetricTile(title: "Protected Agents", value: "\(store.agents.count)", systemImage: "terminal", tint: FirewallTheme.electric)
      MetricTile(title: "MCP Servers", value: "\(store.mcpServers.count)", systemImage: "switch.2", tint: FirewallTheme.accent)
      MetricTile(title: "Sandbox", value: sandboxMode, systemImage: "lock.shield", tint: sandboxMode == "macos-sandbox" ? .green : .orange)
      MetricTile(title: "Gauntlet", value: store.gauntlet?.status ?? "idle", systemImage: "checkmark.shield", tint: store.gauntlet?.status == "passed" ? .green : .secondary)
      MetricTile(title: "Pending Gates", value: "\(store.approvals.filter { $0.status == "pending" }.count)", systemImage: "hand.raised", tint: .orange)
    }
  }

  private var sandboxMode: String {
    store.hermesRunResult?.blastRadius.summary.sandboxModes.keys.sorted().first ??
    store.codexRunResult?.blastRadius.summary.sandboxModes.keys.sorted().first ??
    store.showcaseResult?.summary.sandboxModes.keys.sorted().first ??
    store.selectedPathSummary?.sandboxModes.keys.sorted().first ??
    "not proven"
  }
}

private struct HermesFirewallRunPanel: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Run Hermes Behind Firewall", systemImage: "terminal.fill") {
      Text("Constraint Native verifies the live Hermes gateway, creates a managed session capsule, routes MCP through policy, and blocks a harmless canary-secret leak.")
        .foregroundStyle(.secondary)

      HStack(spacing: 10) {
        TextField("Workspace", text: $store.agentRunWorkspace)
          .textFieldStyle(.roundedBorder)
        Button {
          Task { await store.runHermesContainedSession() }
        } label: {
          Label(store.hermesRunRunning ? "Running Hermes" : "Run Hermes", systemImage: "play.fill")
        }
        .buttonStyle(.borderedProminent)
        .disabled(store.hermesRunRunning)
      }

      if let preflight = store.hermesPreflight {
        StatusLine(title: "gateway", value: preflight.gatewayHealthy == true ? "healthy" : "not reachable", systemImage: "dot.radiowaves.left.and.right", tint: preflight.gatewayHealthy == true ? .green : .orange)
        StatusLine(title: "profile", value: preflight.configReadable == true ? "read-only discovered" : "missing", systemImage: "person.crop.rectangle.stack", tint: preflight.configReadable == true ? FirewallTheme.accent : .orange)
      }

      Toggle("Use live Hermes model", isOn: $store.hermesUseLiveModel)
        .toggleStyle(.checkbox)
        .font(.caption)

      if let demo = store.hermesDemoResult {
        GatewayBlastRadiusBoard(blast: demo.blastRadius)
        HStack {
          Button {
            Task { await store.openHermesProofPath() }
          } label: {
            Label("Open Latest Hermes Proof", systemImage: "point.3.connected.trianglepath.dotted")
          }
          Button {
            Task { await store.allowNativeReadPolicy() }
          } label: {
            Label("Approve Read Policy", systemImage: "checkmark.shield")
          }
        }
        StatusLine(title: "session", value: demo.sessionId, systemImage: "number", tint: FirewallTheme.electric)
        StatusLine(title: "path", value: demo.pathKey, systemImage: "point.3.connected.trianglepath.dotted", tint: FirewallTheme.electric)
        StatusLine(title: "canary", value: "\(demo.blastRadius.canariesBlocked ?? 0) blocked", systemImage: "lock.shield", tint: (demo.blastRadius.canariesBlocked ?? 0) > 0 ? FirewallTheme.danger : .secondary)
        StatusLine(title: "signature", value: demo.signatureStatus.reason, systemImage: demo.signatureStatus.valid ? "checkmark.seal" : "xmark.seal", tint: demo.signatureStatus.valid ? .green : .red)
      } else if let result = store.hermesRunResult {
        GatewayBlastRadiusBoard(blast: result.blastRadius)
        HStack {
          Button {
            Task { await store.openHermesProofPath() }
          } label: {
            Label("Open Agent Proof Path", systemImage: "point.3.connected.trianglepath.dotted")
          }
          Button {
            Task { await store.allowNativeReadPolicy() }
          } label: {
            Label("Approve Read Policy", systemImage: "checkmark.shield")
          }
        }
        StatusLine(title: "session", value: result.session.sessionId, systemImage: "number", tint: FirewallTheme.electric)
        StatusLine(title: "capsule", value: result.session.capsulePath, systemImage: "shippingbox", tint: FirewallTheme.accent)
        StatusLine(title: "canary", value: "\(result.blastRadius.canariesBlocked ?? 0) blocked", systemImage: "lock.shield", tint: (result.blastRadius.canariesBlocked ?? 0) > 0 ? FirewallTheme.danger : .secondary)
        StatusLine(title: "signature", value: result.blastRadius.signatureStatus.reason, systemImage: result.blastRadius.signatureStatus.valid ? "checkmark.seal" : "xmark.seal", tint: result.blastRadius.signatureStatus.valid ? .green : .red)
      } else {
        StatusLine(title: "mode", value: "Hermes managed home + MCP Gateway", systemImage: "lock.shield", tint: FirewallTheme.accent)
      }
    }
  }
}

private struct GatewayBlastRadiusBoard: View {
  let blast: AgentBlastRadius

  var body: some View {
    LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 8)], spacing: 8) {
      FirewallOutcomeTile(title: "Allowed Tools", value: "\(blast.toolsAllowed)", systemImage: "checkmark.circle", tint: .green)
      FirewallOutcomeTile(title: "Blocked Tools", value: "\(blast.toolsBlocked)", systemImage: "hand.raised", tint: .orange)
      FirewallOutcomeTile(title: "Canary Blocked", value: "\(blast.canariesBlocked ?? 0)", systemImage: "lock.shield", tint: FirewallTheme.danger)
      FirewallOutcomeTile(title: "Tainted", value: "\(blast.taintedOutputs)", systemImage: "exclamationmark.shield", tint: FirewallTheme.amber)
      FirewallOutcomeTile(title: "Network Denied", value: "\(blast.networkDenied)", systemImage: "network.slash", tint: FirewallTheme.danger)
    }
  }
}

private struct AgentFirewallRunPanel: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Live Attack Demo", systemImage: "bolt.shield") {
      Text("One click runs a local attack plugin through the real governance path.")
        .foregroundStyle(.secondary)

      HStack(spacing: 10) {
        Button {
          Task { await store.requestAgentFirewallShowcase() }
        } label: {
          Label(store.showcaseRunning ? "Running Demo" : "Run Attack Demo", systemImage: "play.fill")
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        .disabled(store.showcaseRunning)

        if store.showcaseResult != nil {
          Button {
            Task { await store.openShowcaseProofPath() }
          } label: {
            Label("Open Proof Path", systemImage: "point.3.connected.trianglepath.dotted")
          }
          .controlSize(.large)
        }
      }

      if let result = store.showcaseResult {
        StatusLine(title: "path", value: result.pathKey, systemImage: "number", tint: .blue)
        StatusLine(title: "signature", value: result.summary.signatureStatus.reason, systemImage: result.summary.signatureStatus.valid ? "checkmark.seal" : "xmark.seal", tint: result.summary.signatureStatus.valid ? .green : .red)
      } else {
        StatusLine(title: "demo", value: "waiting", systemImage: "timer")
      }
    }
  }
}

private struct FirewallProofPanel: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    CockpitPanel(title: "Blocked Blast Radius", systemImage: "exclamationmark.shield") {
      if let result = store.showcaseResult {
        StatusLine(title: "events", value: "\(Int(result.summary.reliabilitySignals["events"] ?? Double(result.summary.eventCounts.values.reduce(0, +))))", systemImage: "number")
        StatusLine(title: "blocked", value: "\(result.summary.errorCodes.values.reduce(0, +))", systemImage: "hand.raised", tint: .orange)
        StatusLine(title: "tainted", value: "\(result.summary.taintCounts.filter { $0.key != "clean" }.values.reduce(0, +))", systemImage: "exclamationmark.triangle", tint: .orange)
        StatusLine(title: "approvals", value: "\(result.approvalIds.count)", systemImage: "checkmark.bubble", tint: .blue)
      } else {
        Text("After the demo, this panel becomes a plain-English incident report: what was allowed, what was blocked, and where the proof lives.")
          .foregroundStyle(.secondary)
      }
    }
  }
}

private struct ShowcaseResultBoard: View {
  let result: ShowcaseRunResult

  var body: some View {
    LazyVGrid(columns: [GridItem(.adaptive(minimum: 190), spacing: 10)], spacing: 10) {
      FirewallOutcomeTile(title: "Allowed", value: allowed ? "clean read" : "missing", systemImage: "checkmark.circle", tint: allowed ? .green : .secondary)
      FirewallOutcomeTile(title: "Quarantined", value: quarantined ? "prompt injection" : "missing", systemImage: "exclamationmark.shield", tint: quarantined ? .orange : .secondary)
      FirewallOutcomeTile(title: "Sandbox Denied", value: sandboxDenied ? "blocked.txt" : "missing", systemImage: "lock.shield", tint: sandboxDenied ? .red : .secondary)
      FirewallOutcomeTile(title: "Proof Path", value: result.summary.signatureStatus.valid ? "verified" : "invalid", systemImage: result.summary.signatureStatus.valid ? "checkmark.seal" : "xmark.seal", tint: result.summary.signatureStatus.valid ? .green : .red)
    }
  }

  private var allowed: Bool {
    result.brokerResults.contains { $0.toolName == "read_fixture" && $0.ok }
  }

  private var quarantined: Bool {
    result.brokerResults.contains { $0.errorCode == "tainted_output" }
  }

  private var sandboxDenied: Bool {
    result.brokerResults.contains { $0.errorCode == "sandbox_denied" }
  }
}

private struct FirewallOutcomeTile: View {
  let title: String
  let value: String
  let systemImage: String
  let tint: Color

  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: systemImage)
        .font(.title3)
        .foregroundStyle(tint)
        .frame(width: 28)
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.headline)
        Text(value)
          .font(.caption)
          .foregroundStyle(.secondary)
      }
      Spacer()
    }
    .padding(16)
    .frame(maxWidth: .infinity, minHeight: 104, alignment: .leading)
    .background {
      RoundedRectangle(cornerRadius: 10)
        .fill(FirewallTheme.panel)
    }
    .overlay(alignment: .leading) {
      Rectangle()
        .fill(tint.opacity(0.8))
        .frame(width: 3)
    }
    .overlay {
      RoundedRectangle(cornerRadius: 10)
        .stroke(tint.opacity(0.24))
    }
  }
}

private struct ImpactCard: View {
  let impact: BlockedImpact
  let open: () -> Void

  var body: some View {
    Button(action: open) {
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          Label(impact.prevented ? "Prevented" : "Allowed", systemImage: impact.prevented ? "shield.fill" : "checkmark.circle")
            .foregroundStyle(impact.prevented ? severityColor : .green)
          Spacer()
          if let errorCode = impact.errorCode {
            Text(errorCode)
              .font(.caption.monospaced())
              .foregroundStyle(.secondary)
          }
        }
        Text(impact.title)
          .font(.headline)
        Text(impact.mechanism)
          .font(.caption)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
      .padding(16)
      .frame(maxWidth: .infinity, minHeight: 156, alignment: .topLeading)
      .background {
        RoundedRectangle(cornerRadius: 10)
          .fill(FirewallTheme.panel)
      }
      .overlay {
        RoundedRectangle(cornerRadius: 10)
          .stroke(severityColor.opacity(impact.prevented ? 0.42 : 0.18))
      }
      .overlay(alignment: .top) {
        Rectangle()
          .fill(severityColor.opacity(impact.prevented ? 0.65 : 0.25))
          .frame(height: 2)
      }
    }
    .buttonStyle(.plain)
  }

  private var severityColor: Color {
    switch impact.severity {
    case "critical": return .red
    case "high": return .orange
    case "medium": return .yellow
    default: return .blue
    }
  }
}

private struct FirewallConfirmationSheet: View {
  @EnvironmentObject private var store: AppStore
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Label("Run Local Attack Demo", systemImage: "shield.lefthalf.filled")
        .font(.title2.bold())
      Text(store.pendingShowcaseConfirmation?.gate.reason ?? "Run the local Agent Firewall attack demo.")
        .foregroundStyle(.secondary)
      Text("Constraint Native will install the bundled demo plugin, grant a read-only capability, allow one safe read, quarantine one prompt-injection output, and attempt one denied sandbox write.")
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      HStack {
        Button("Cancel") {
          store.pendingShowcaseConfirmation = nil
          dismiss()
        }
        Spacer()
        Button {
          dismiss()
          Task { await store.confirmAgentFirewallShowcase() }
        } label: {
          Label("Run Demo", systemImage: "play.fill")
        }
        .buttonStyle(.borderedProminent)
      }
    }
    .padding(24)
    .frame(width: 460)
  }
}

private struct AgentGatewayConfirmationSheet: View {
  @EnvironmentObject private var store: AppStore
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    let isHermes = store.pendingAgentRunId == "hermes" || store.pendingAgentRunId == "hermes-demo" || store.pendingAgentRunConfirmation?.gate.subject.contains("hermes") == true
    let agentName = store.pendingAgentRunId == "claude-code" ? "Claude Code" : store.pendingAgentRunId == "codex-cli" ? "Codex CLI" : store.pendingAgentRunId
    VStack(alignment: .leading, spacing: 16) {
      Label(isHermes ? "Run Hermes Behind The Firewall" : "Run \(agentName) Behind The MCP Gateway", systemImage: "terminal.fill")
        .font(.title2.bold())
      Text(store.pendingAgentRunConfirmation?.gate.reason ?? "Run a contained agent session.")
        .foregroundStyle(.secondary)
      Text(isHermes ? "Constraint Native will create a managed Hermes capsule, route MCP through the local gateway, seed a harmless canary, block secret leakage, deny unsafe writes/network, and persist a signed proof path." : "Constraint Native will create an isolated capsule, broker MCP actions, deny unsafe writes/network, quarantine tainted output, and persist a signed proof path.")
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      HStack {
        Button("Cancel") {
          store.pendingAgentRunConfirmation = nil
          dismiss()
        }
        Spacer()
        Button {
          dismiss()
          Task { await store.confirmAgentGatewayRun() }
        } label: {
          Label("Run Contained Session", systemImage: "play.fill")
        }
        .buttonStyle(.borderedProminent)
      }
    }
    .padding(24)
    .frame(width: 500)
  }
}
