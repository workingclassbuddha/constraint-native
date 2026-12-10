import SwiftUI

struct SettingsView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Settings", systemImage: "gearshape") {
      CockpitPanel(title: "Runtime", systemImage: "server.rack") {
        TextField("Bundled plugin source", text: $store.pluginSourcePath)
          .textFieldStyle(.roundedBorder)
        StatusLine(title: "port", value: "\(store.runtimePort)", systemImage: "network")
        StatusLine(title: "trust", value: store.trustStatus?.fingerprint ?? "not initialized", systemImage: "key")
        StatusLine(title: "local API", value: store.setupStatus?.localApiProtected == true ? "token protected" : "dev mode", systemImage: store.setupStatus?.localApiProtected == true ? "lock.fill" : "lock.open", tint: store.setupStatus?.localApiProtected == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        StatusLine(title: "strict runner", value: store.setupStatus?.strictSandboxUsable == true ? "ready" : "pending", systemImage: "checkmark.shield", tint: store.setupStatus?.strictSandboxUsable == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        StatusLine(title: "compatibility path", value: readContainmentLabel(store.setupStatus?.sandboxReadContainment), systemImage: "exclamationmark.shield", tint: readContainmentTint(store.setupStatus?.sandboxReadContainment))
      }

      CockpitPanel(title: "First Run", systemImage: "sparkles") {
        Toggle(isOn: Binding(get: {
          store.allowLiveHermesRuns
        }, set: { value in
          store.setAllowLiveHermesRuns(value)
        })) {
          VStack(alignment: .leading, spacing: 2) {
            Text("Allow live Hermes runs")
            Text("The runtime still needs to be restarted before the live env gate is active.")
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
        HStack {
          Button {
            Task { await store.enableLiveHermesAndRestart() }
          } label: {
            Label("Restart With Live Hermes", systemImage: "bolt.shield")
          }
          Button {
            store.resetFirstRun()
          } label: {
            Label("Reset First Run", systemImage: "arrow.counterclockwise")
          }
        }
        StatusLine(title: "live gate", value: store.setupStatus?.liveHermesEnabled == true ? "enabled" : "off", systemImage: "bolt", tint: store.setupStatus?.liveHermesEnabled == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
      }

      CockpitPanel(title: "Proof Reports", systemImage: "doc.text.magnifyingglass") {
        Button {
          Task { await store.exportSelectedProofReport() }
        } label: {
          Label("Export Selected Proof", systemImage: "square.and.arrow.up")
        }
        if let report = store.proofReportResult {
          StatusLine(title: "report", value: report.reportPath, systemImage: "doc.text", tint: FirewallTheme.gold)
          StatusLine(title: "summary", value: report.summaryJsonPath, systemImage: "curlybraces", tint: FirewallTheme.verified)
          if let pathJson = report.pathJsonPath {
            StatusLine(title: "canonical path", value: pathJson, systemImage: "signature", tint: FirewallTheme.verified)
          }
          if let redacted = report.pathRedactedJsonPath {
            StatusLine(title: "redacted path", value: redacted, systemImage: "eye.slash", tint: FirewallTheme.quarantined)
          }
          StatusLine(title: "verification key", value: report.verificationKeys?.first?.fingerprint ?? report.verificationKeyPath ?? "not exported", systemImage: "key.viewfinder", tint: report.verificationKeys?.first?.fingerprint == nil ? .secondary : FirewallTheme.electric)
          let verification = store.proofVerificationResult ?? report.verification
          StatusLine(title: "offline verify", value: verification?.valid == true ? "verified" : (verification?.reason ?? "not run"), systemImage: verification?.valid == true ? "checkmark.seal" : "xmark.seal", tint: verification?.valid == true ? FirewallTheme.allowed : FirewallTheme.quarantined)
        } else {
          Label("No proof export", systemImage: "exclamationmark.triangle")
            .font(.headline)
            .foregroundStyle(FirewallTheme.quarantined)
          Text("Select a proof path and export it before a beta demo handoff.")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
      }

      CockpitPanel(title: "Package Acceptance", systemImage: "shippingbox") {
        Label("Developer ID required for public distribution", systemImage: "exclamationmark.triangle")
          .font(.headline)
          .foregroundStyle(FirewallTheme.quarantined)
        Text("Local acceptance can pass with ad-hoc signing, but Gatekeeper will reject the app until CNA_DEVELOPER_ID_APPLICATION and CNA_NOTARY_PROFILE are configured.")
          .font(.caption)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
        Text("spctl / notarytool")
          .font(.system(.caption2, design: .monospaced))
          .foregroundStyle(.tertiary)
      }
    }
  }
}
