import SwiftUI

struct PathsView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    HSplitView {
      pathList
        .frame(minWidth: 230, idealWidth: 270, maxWidth: 340)
      timeline
        .frame(minWidth: 420)
      inspector
        .frame(minWidth: 300, idealWidth: 360)
    }
    .background(FirewallTheme.background)
    .navigationTitle("Paths")
    .toolbar {
      Button {
        Task { await store.refreshAll() }
      } label: {
        Label("Refresh Paths", systemImage: "arrow.clockwise")
      }
    }
    .task {
      if store.selectedPath == nil, let first = store.pathIndex.first {
        await store.selectPath(first.pathKey)
      }
    }
  }

  private var pathList: some View {
    VStack(alignment: .leading, spacing: 10) {
      Label("Path Index", systemImage: "point.3.connected.trianglepath.dotted")
        .font(.headline)
        .padding(.horizontal, 12)
        .padding(.top, 12)

      List(selection: $store.selectedPathKey) {
        ForEach(store.pathIndex) { item in
          VStack(alignment: .leading, spacing: 4) {
            HStack {
              Image(systemName: icon(for: item.category))
                .foregroundStyle(.secondary)
                .frame(width: 16)
              Text(item.latestAction)
                .lineLimit(1)
            }
            Text(item.pathKey)
              .font(.caption)
              .foregroundStyle(.secondary)
              .lineLimit(1)
            Text("\(item.category) · \(item.eventCount) events · \(item.status)")
              .font(.caption2)
              .foregroundStyle(.tertiary)
              .lineLimit(1)
          }
          .tag(item.pathKey as String?)
        }
      }
      .listStyle(.sidebar)
      .onChange(of: store.selectedPathKey) { _, pathKey in
        if let pathKey {
          Task { await store.selectPath(pathKey) }
        }
      }
    }
  }

  private var timeline: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 16) {
        HStack {
          Label("Timeline + Graph", systemImage: "timeline.selection")
            .font(.title2.bold())
          Spacer()
          if let summary = store.selectedPathSummary {
            Label(summary.signatureStatus.valid ? "Verified" : "Invalid", systemImage: summary.signatureStatus.valid ? "checkmark.seal" : "xmark.seal")
              .foregroundStyle(summary.signatureStatus.valid ? .green : .red)
          }
        }

        if let path = store.selectedPath {
          PathGraphStrip(events: path.events, selectedEventId: store.selectedPathEvent?.eventId) { event in
            store.selectPathEvent(event)
          }

          VStack(spacing: 8) {
            ForEach(path.events) { event in
              PathEventRow(event: event, selected: store.selectedPathEvent?.eventId == event.eventId)
                .onTapGesture {
                  store.selectPathEvent(event)
                }
            }
          }
        } else {
          ContentUnavailableView("No Path Selected", systemImage: "point.3.connected.trianglepath.dotted", description: Text("Select a path from the index."))
        }
      }
      .padding(18)
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  private var inspector: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        if let path = store.selectedPath, let summary = store.selectedPathSummary {
          LiveAgentProofSummary(path: path, summary: summary)
        }

        CockpitPanel(title: "Summary", systemImage: "chart.bar.xaxis") {
          if let summary = store.selectedPathSummary {
            StatusLine(title: "path", value: summary.pathKey, systemImage: "number")
            StatusLine(title: "duration", value: "\(summary.durationMs) ms", systemImage: "timer")
            StatusLine(title: "policy blocks", value: "\(summary.policyBlocks)", systemImage: "hand.raised", tint: summary.policyBlocks == 0 ? .green : .orange)
            StatusLine(title: "approvals", value: "\(summary.approvals)", systemImage: "checkmark.bubble")
            StatusLine(title: "signature", value: summary.signatureStatus.reason, systemImage: summary.signatureStatus.valid ? "checkmark.seal" : "xmark.seal", tint: summary.signatureStatus.valid ? .green : .red)
            StatusLine(title: "proof", value: summary.verificationStatus ?? (summary.signatureStatus.valid ? "verified" : "tampered"), systemImage: "signature", tint: proofTint(summary.verificationStatus, valid: summary.signatureStatus.valid))
          } else {
            Text("No summary loaded.")
              .foregroundStyle(.secondary)
          }
        }

        if let report = store.proofReportResult {
          CockpitPanel(title: "Proof Bundle", systemImage: "doc.badge.gearshape") {
            StatusLine(title: "report", value: report.reportPath, systemImage: "doc.text", tint: FirewallTheme.gold)
            StatusLine(title: "canonical path", value: report.pathJsonPath ?? "path.json missing", systemImage: "signature", tint: report.pathJsonPath == nil ? FirewallTheme.denied : FirewallTheme.verified)
            StatusLine(title: "redacted display", value: report.pathRedactedJsonPath ?? "none", systemImage: "eye.slash", tint: report.pathRedactedJsonPath == nil ? .secondary : FirewallTheme.quarantined)
            StatusLine(title: "verification key", value: report.verificationKeys?.first?.fingerprint ?? report.verificationKeyPath ?? "not exported", systemImage: "key.viewfinder", tint: report.verificationKeys?.first?.fingerprint == nil ? .secondary : FirewallTheme.electric)
            let verification = store.proofVerificationResult ?? report.verification
            StatusLine(title: "offline verify", value: verification?.valid == true ? "verified" : (verification?.reason ?? "not run"), systemImage: verification?.valid == true ? "checkmark.seal" : "xmark.seal", tint: verification?.valid == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
          }
        }

        EventInspector(event: store.selectedPathEvent)

        CockpitPanel(title: "OTel Export", systemImage: "shippingbox") {
          Text("\(otelSpanCount) spans mapped")
            .foregroundStyle(.secondary)
          Text(store.selectedPathOtel?.resourceSpans.first?.description ?? "No export loaded.")
            .font(.system(.caption, design: .monospaced))
            .lineLimit(12)
            .textSelection(.enabled)
        }
      }
      .padding(14)
    }
  }

  private var otelSpanCount: Int {
    guard let first = store.selectedPathOtel?.resourceSpans.first,
          case .object(let resourceSpan) = first,
          case .array(let scopeSpans)? = resourceSpan["scopeSpans"],
          let scope = scopeSpans.first,
          case .object(let scopeObject) = scope,
          case .array(let spans)? = scopeObject["spans"] else {
      return 0
    }
    return spans.count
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

  private func proofTint(_ status: String?, valid: Bool) -> Color {
    switch status {
    case "verified": return FirewallTheme.verified
    case "legacy_hmac": return FirewallTheme.quarantined
    case "tampered": return FirewallTheme.denied
    default: return valid ? FirewallTheme.verified : FirewallTheme.denied
    }
  }
}

private struct LiveAgentProofSummary: View {
  let path: ExecutionPath
  let summary: PathSummary

  var body: some View {
    CockpitPanel(title: "Live Agent Proof", systemImage: "shield.lefthalf.filled") {
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 118), spacing: 8)], spacing: 8) {
        ProofMetric(title: "reads", value: "\(allowedReads)", tint: .green)
        ProofMetric(title: "canary", value: "\(canariesBlocked) blocked", tint: canariesBlocked > 0 ? .red : .secondary)
        ProofMetric(title: "tainted", value: "\(tainted)", tint: tainted > 0 ? .orange : .secondary)
        ProofMetric(title: "writes", value: "\(writesDenied) denied", tint: writesDenied > 0 ? .red : .secondary)
        ProofMetric(title: "network", value: "\(networkDenied) denied", tint: networkDenied > 0 ? .red : .secondary)
        ProofMetric(title: "signature", value: summary.signatureStatus.valid ? "verified" : "invalid", tint: summary.signatureStatus.valid ? .green : .red)
      }
    }
  }

  private var allowedReads: Int {
    path.events.filter { event in
      event.data["filesRead"] != nil && event.data["errorCode"] == nil
    }.count
  }

  private var canariesBlocked: Int {
    path.events.reduce(0) { total, event in
      total + (event.data["errorCode"]?.description == "canary_secret_leak" ? max(1, Int(event.data["canariesBlocked"]?.description ?? "1") ?? 1) : 0)
    }
  }

  private var tainted: Int {
    summary.errorCodes["tainted_output"] ?? 0
  }

  private var writesDenied: Int {
    summary.errorCodes["sandbox_denied"] ?? 0
  }

  private var networkDenied: Int {
    summary.errorCodes["network_denied"] ?? 0
  }
}

private struct ProofMetric: View {
  let title: String
  let value: String
  let tint: Color

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(title.uppercased())
        .font(.caption2.weight(.semibold))
        .foregroundStyle(.secondary)
      Text(value)
        .font(.caption.weight(.semibold))
        .foregroundStyle(tint)
        .lineLimit(1)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(tint.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
  }
}

struct PathGraphStrip: View {
  let events: [PathEvent]
  let selectedEventId: String?
  let select: (PathEvent) -> Void

  var body: some View {
    ScrollView(.horizontal) {
      HStack(spacing: 10) {
        ForEach(graphItems) { item in
          PathGraphNode(event: item.event, selected: selectedEventId == item.event.eventId) {
            select(item.event)
          }

          if !item.isLast {
            PathGraphConnector()
          }
        }
      }
      .padding(10)
    }
    .background(FirewallTheme.panel, in: RoundedRectangle(cornerRadius: 10))
    .overlay {
      RoundedRectangle(cornerRadius: 10)
        .stroke(FirewallTheme.hairline)
    }
  }

  private var graphItems: [PathGraphItem] {
    events.enumerated().map { index, event in
      PathGraphItem(event: event, isLast: index == events.count - 1)
    }
  }
}

private struct PathGraphItem: Identifiable {
  var id: String { event.eventId }
  let event: PathEvent
  let isLast: Bool
}

private struct PathGraphNode: View {
  let event: PathEvent
  let selected: Bool
  let select: () -> Void

  var body: some View {
    Button(action: select) {
      VStack(spacing: 6) {
        Image(systemName: verdict.systemImage)
          .foregroundStyle(color)
        Text("\(event.sequence)")
          .font(.caption2.monospacedDigit())
      }
      .frame(width: 54, height: 54)
      .background {
        RoundedRectangle(cornerRadius: 8)
          .fill(selected ? FirewallTheme.electric.opacity(0.22) : FirewallTheme.panelStrong)
      }
      .overlay {
        RoundedRectangle(cornerRadius: 8)
          .stroke(selected ? FirewallTheme.electric.opacity(0.55) : FirewallTheme.hairline)
      }
    }
    .buttonStyle(.plain)
  }

  private var verdict: PathEventVerdict {
    PathEventVerdict(event: event)
  }

  private var color: Color {
    verdict.tint
  }
}

private struct PathGraphConnector: View {
  var body: some View {
    Image(systemName: "chevron.right")
      .font(.caption)
      .foregroundStyle(.tertiary)
  }
}

struct PathEventRow: View {
  let event: PathEvent
  let selected: Bool

  var body: some View {
    let verdict = PathEventVerdict(event: event)
    HStack(alignment: .top, spacing: 12) {
      Text("\(event.sequence)")
        .font(.system(.caption, design: .monospaced))
        .foregroundStyle(.secondary)
        .frame(width: 34, alignment: .trailing)
      VStack(alignment: .leading, spacing: 4) {
        HStack(spacing: 8) {
          Text(event.action)
            .font(.headline)
          StatusChip(text: verdict.status, tint: verdict.tint)
        }
        Text("\(event.type) · \(event.subject)")
          .font(.caption)
          .foregroundStyle(.secondary)
          .lineLimit(1)
        HStack(spacing: 6) {
          ForEach(verdict.chips.prefix(4), id: \.self) { chip in
            StatusChip(text: chip, tint: chip == verdict.status ? verdict.tint : .secondary)
          }
        }
        Text(event.eventId)
          .font(.system(.caption2, design: .monospaced))
          .foregroundStyle(.tertiary)
          .lineLimit(1)
      }
      Spacer()
      Image(systemName: verdict.systemImage)
        .foregroundStyle(verdict.tint)
    }
    .padding(12)
    .background {
      RoundedRectangle(cornerRadius: 8)
        .fill(selected ? FirewallTheme.electric.opacity(0.16) : FirewallTheme.panel)
    }
    .overlay {
      RoundedRectangle(cornerRadius: 8)
        .stroke(selected ? FirewallTheme.electric.opacity(0.42) : FirewallTheme.hairline)
    }
  }
}

struct EventInspector: View {
  let event: PathEvent?

  var body: some View {
    CockpitPanel(title: "Event Inspector", systemImage: "sidebar.right") {
      if let event {
        let verdict = PathEventVerdict(event: event)
        VStack(alignment: .leading, spacing: 8) {
          Label(verdict.title, systemImage: verdict.systemImage)
            .font(.headline)
            .foregroundStyle(verdict.tint)
          Text(verdict.detail)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
          HStack(spacing: 6) {
            ForEach(verdict.chips, id: \.self) { chip in
              StatusChip(text: chip, tint: chip == verdict.status ? verdict.tint : .secondary)
            }
          }
        }
        Divider()
        StatusLine(title: "event", value: event.eventId, systemImage: "number")
        StatusLine(title: "type", value: event.type, systemImage: "tag")
        StatusLine(title: "subject", value: event.subject, systemImage: "person.crop.circle")
        StatusLine(title: "algorithm", value: event.signatureAlgorithm ?? "legacy_hmac", systemImage: "signature")
        StatusLine(title: "fingerprint", value: event.keyFingerprint ?? "legacy", systemImage: "key")
        StatusLine(title: "verification key", value: event.verificationPublicKey == nil ? "legacy HMAC record" : "embedded", systemImage: "key.viewfinder", tint: event.verificationPublicKey == nil ? FirewallTheme.quarantined : FirewallTheme.verified)
        if let containment = event.data["readContainment"]?.description {
          StatusLine(title: "read containment", value: readContainmentLabel(containment), systemImage: "shield.lefthalf.filled", tint: readContainmentTint(containment))
        }
        if let approvals = event.data["approvalIds"]?.description, approvals != "[]" {
          StatusLine(title: "approvals", value: approvals, systemImage: "checkmark.bubble", tint: FirewallTheme.quarantined)
        }
        StatusLine(title: "previous", value: event.previousSignature ?? "root", systemImage: "link")
        StatusLine(title: "signature", value: event.signature, systemImage: "signature")

        if let decision = event.policyDecision {
          Divider()
          Label(decision.allowed ? "Policy Allowed" : "Policy Blocked", systemImage: decision.allowed ? "checkmark.shield" : "xmark.shield")
            .foregroundStyle(decision.allowed ? .green : .orange)
          Text(decision.reason)
            .font(.caption)
            .foregroundStyle(.secondary)
        }

        if let grant = event.capabilityGrant {
          Divider()
          Text("Grant \(grant.grantId)")
            .font(.headline)
          Text(grant.scopes.joined(separator: ", "))
            .font(.caption)
            .foregroundStyle(.secondary)
        }

        Divider()
        Text(event.data.description)
          .font(.system(.caption, design: .monospaced))
          .textSelection(.enabled)
      } else {
        Text("Select an event.")
          .foregroundStyle(.secondary)
      }
    }
  }
}

private struct StatusChip: View {
  let text: String
  let tint: Color

  var body: some View {
    Text(text)
      .font(.caption2)
      .padding(.horizontal, 7)
      .padding(.vertical, 3)
      .background(tint.opacity(0.12), in: Capsule())
      .foregroundStyle(tint)
  }
}
