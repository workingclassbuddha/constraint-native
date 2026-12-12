import SwiftUI

enum FirewallTheme {
  static let background = Color(red: 0.055, green: 0.057, blue: 0.052)
  static let surface = Color(red: 0.075, green: 0.078, blue: 0.073)
  static let surfaceElevated = Color(red: 0.11, green: 0.105, blue: 0.09)
  static let panel = Color.white.opacity(0.055)
  static let panelStrong = Color.white.opacity(0.085)
  static let hairline = Color.white.opacity(0.13)
  static let hairlineStrong = Color.white.opacity(0.24)
  static let accent = Color(red: 0.22, green: 0.86, blue: 0.66)
  static let gold = Color(red: 0.98, green: 0.73, blue: 0.28)
  static let allowed = Color(red: 0.22, green: 0.86, blue: 0.48)
  static let quarantined = Color(red: 1.0, green: 0.62, blue: 0.18)
  static let denied = Color(red: 1.0, green: 0.25, blue: 0.27)
  static let verified = Color(red: 0.38, green: 0.73, blue: 1.0)
  static let amber = Color(red: 1.0, green: 0.66, blue: 0.23)
  static let danger = Color(red: 1.0, green: 0.28, blue: 0.34)
  static let electric = Color(red: 0.34, green: 0.67, blue: 1.0)
}

func readContainmentLabel(_ value: String?) -> String {
  switch value {
  case "strict": return "strict"
  case "compatibility": return "approved compatibility"
  case "home-and-repo-denied": return "home and repo denied"
  case "policy-only": return "policy-only"
  default: return "unknown"
  }
}

func readContainmentTint(_ value: String?) -> Color {
  switch value {
  case "strict": return FirewallTheme.allowed
  case "compatibility": return FirewallTheme.quarantined
  case "home-and-repo-denied": return FirewallTheme.quarantined
  case "policy-only": return FirewallTheme.denied
  default: return .secondary
  }
}

func launchBoundaryLabel(_ value: String?) -> String {
  switch value {
  case "full": return "fully contained"
  case "mediated": return "gateway-mediated"
  case "blocked": return "observed only"
  default: return "unknown"
  }
}

func launchBoundaryTint(_ value: String?) -> Color {
  switch value {
  case "full": return FirewallTheme.allowed
  case "mediated": return FirewallTheme.quarantined
  case "blocked": return FirewallTheme.denied
  default: return .secondary
  }
}

func protocolBoundaryLabel(_ value: String) -> String {
  switch value {
  case "strict-native-json": return "strict native"
  case "native-json", "mcp-stdio": return "compatibility approval"
  default: return value
  }
}

func protocolBoundaryTint(_ value: String) -> Color {
  value == "strict-native-json" ? FirewallTheme.allowed : FirewallTheme.quarantined
}

struct DetailScaffold<Content: View>: View {
  let title: String
  let systemImage: String
  var subtitle: String? = nil
  @ViewBuilder var content: Content

  var body: some View {
    ZStack {
      FirewallTheme.background
        .ignoresSafeArea()

      ScrollView {
        VStack(alignment: .leading, spacing: 20) {
          VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage)
              .font(.largeTitle.weight(.bold))
              .foregroundStyle(.primary)
            if let subtitle {
              Text(subtitle)
                .font(.callout)
                .foregroundStyle(.secondary)
            }
          }
          content
        }
        .padding(24)
        .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
    .navigationTitle(title)
  }
}

struct CockpitPanel<Content: View>: View {
  let title: String
  let systemImage: String
  @ViewBuilder var content: Content

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Label(title, systemImage: systemImage)
        .font(.headline)
        .foregroundStyle(.primary)
      content
    }
    .padding(16)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background {
      RoundedRectangle(cornerRadius: 10)
        .fill(FirewallTheme.panel)
    }
    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10))
    .overlay {
      RoundedRectangle(cornerRadius: 10)
        .stroke(FirewallTheme.hairline)
    }
  }
}

struct MetricTile: View {
  let title: String
  let value: String
  let systemImage: String
  var tint: Color = .secondary

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Image(systemName: systemImage)
          .foregroundStyle(tint)
          .font(.headline)
        Spacer()
      }
      Text(value)
        .font(.title2.weight(.bold))
        .lineLimit(1)
        .minimumScaleFactor(0.8)
      Text(title)
        .font(.caption)
        .foregroundStyle(.secondary)
        .lineLimit(1)
    }
    .padding(14)
    .frame(maxWidth: .infinity, minHeight: 96, alignment: .leading)
    .background {
      RoundedRectangle(cornerRadius: 10)
        .fill(FirewallTheme.panel)
    }
    .overlay {
      RoundedRectangle(cornerRadius: 10)
        .stroke(tint.opacity(0.24))
    }
  }
}

struct StatusLine: View {
  let title: String
  let value: String
  let systemImage: String
  var tint: Color = .secondary

  var body: some View {
    HStack(spacing: 8) {
      Image(systemName: systemImage)
        .foregroundStyle(tint)
        .frame(width: 16)
      Text(title)
        .foregroundStyle(.secondary)
      Spacer()
      Text(value)
        .font(.system(.caption, design: .monospaced))
        .textSelection(.enabled)
    }
    .font(.caption)
    .padding(.vertical, 2)
  }
}

struct ProofFileStatus: View {
  let result: ProofVerificationResult?

  var body: some View {
    let covered = result?.coversReport == true
    StatusLine(
      title: "Offline check", value: result?.scopeDescription ?? "Unchecked",
      systemImage: covered ? "checkmark.seal" : "exclamationmark.triangle",
      tint: covered ? FirewallTheme.allowed : FirewallTheme.quarantined
    )
    if covered, let files = result?.verifiedFiles {
      DisclosureGroup("Verified files") {
        Text(files.joined(separator: "\n"))
          .font(.system(.caption, design: .monospaced))
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
      .font(.caption)
    }
  }
}

struct SetupStepper: View {
  let steps: [String]
  let currentIndex: Int

  var body: some View {
    HStack(spacing: 8) {
      ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
        HStack(spacing: 8) {
          Circle()
            .fill(index <= currentIndex ? FirewallTheme.gold : FirewallTheme.hairlineStrong)
            .frame(width: 8, height: 8)
          Text(step)
            .font(.caption.weight(index == currentIndex ? .semibold : .regular))
            .foregroundStyle(index == currentIndex ? .primary : .secondary)
            .lineLimit(1)
          if index != steps.count - 1 {
            Rectangle()
              .fill(index < currentIndex ? FirewallTheme.gold.opacity(0.7) : FirewallTheme.hairline)
              .frame(width: 28, height: 1)
          }
        }
      }
    }
    .padding(10)
    .background(FirewallTheme.surface, in: RoundedRectangle(cornerRadius: 8))
    .overlay {
      RoundedRectangle(cornerRadius: 8)
        .stroke(FirewallTheme.hairline)
    }
  }
}

struct ReadinessCard: View {
  let title: String
  let status: String
  let detail: String
  var system: String? = nil

  private var tint: Color {
    switch status {
    case "ready": return FirewallTheme.allowed
    case "blocked": return FirewallTheme.denied
    default: return FirewallTheme.quarantined
    }
  }

  private var icon: String {
    switch status {
    case "ready": return "checkmark.seal.fill"
    case "blocked": return "xmark.octagon.fill"
    default: return "exclamationmark.triangle.fill"
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Image(systemName: icon)
          .foregroundStyle(tint)
        Text(title)
          .font(.headline)
        Spacer()
        Text(status.uppercased())
          .font(.system(.caption2, design: .monospaced).weight(.bold))
          .foregroundStyle(tint)
      }
      Text(detail)
        .font(.caption)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      if let system {
        Text(system)
          .font(.system(.caption2, design: .monospaced))
          .foregroundStyle(.tertiary)
          .lineLimit(1)
      }
    }
    .padding(14)
    .frame(maxWidth: .infinity, minHeight: 110, alignment: .topLeading)
    .background(FirewallTheme.surface, in: RoundedRectangle(cornerRadius: 8))
    .overlay {
      RoundedRectangle(cornerRadius: 8)
        .stroke(tint.opacity(0.24))
    }
  }
}

struct ProofOutcomeCard: View {
  let title: String
  let value: String
  let systemImage: String
  var tint: Color

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Image(systemName: systemImage)
        .font(.title3)
        .foregroundStyle(tint)
      Text(value)
        .font(.title2.weight(.bold))
        .lineLimit(1)
        .minimumScaleFactor(0.75)
      Text(title)
        .font(.caption)
        .foregroundStyle(.secondary)
    }
    .padding(14)
    .frame(maxWidth: .infinity, minHeight: 112, alignment: .leading)
    .background(FirewallTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 8))
    .overlay {
      RoundedRectangle(cornerRadius: 8)
        .stroke(tint.opacity(0.25))
    }
  }
}

struct PrimaryCommandButton: View {
  let title: String
  let subtitle: String
  let systemImage: String
  var isRunning = false
  var disabled = false
  let action: () -> Void

  var body: some View {
    Button(action: action) {
      HStack(spacing: 12) {
        if isRunning {
          ProgressView()
            .controlSize(.small)
        } else {
          Image(systemName: systemImage)
            .font(.title3.weight(.semibold))
        }
        VStack(alignment: .leading, spacing: 2) {
          Text(title)
            .font(.headline)
          Text(subtitle)
            .font(.caption)
            .foregroundStyle(.black.opacity(0.68))
        }
        Spacer()
      }
      .padding(14)
      .frame(maxWidth: .infinity)
      .foregroundStyle(.black)
      .background {
        RoundedRectangle(cornerRadius: 8)
          .fill(FirewallTheme.gold)
      }
    }
    .buttonStyle(.plain)
    .disabled(disabled || isRunning)
    .opacity(disabled ? 0.55 : 1)
  }
}

struct PlaceholderDetailView: View {
  let title: String
  let systemImage: String
  let text: String

  var body: some View {
    DetailScaffold(title: title, systemImage: systemImage) {
      Text(text)
        .foregroundStyle(.secondary)
    }
  }
}

struct ApprovalBannerView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    if let pending = store.pendingApproval {
      VStack(alignment: .leading, spacing: 10) {
        Label("Approval Required", systemImage: "hand.raised")
          .font(.headline)
        Text("\(pending.gate.action) · \(pending.gate.subject)")
          .font(.caption)
          .foregroundStyle(.secondary)
          .textSelection(.enabled)
        Text(pending.gate.reason)
          .foregroundStyle(.secondary)
        HStack {
          Button("Approve") {
            Task { await store.approvePending() }
          }
          .buttonStyle(.borderedProminent)
          Button("Deny") {
            Task { await store.denyPending() }
          }
        }
      }
      .padding()
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
      .overlay {
        RoundedRectangle(cornerRadius: 10)
          .stroke(FirewallTheme.amber.opacity(0.3))
      }
    }
  }
}
