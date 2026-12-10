import SwiftUI

struct TrustView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Trust", systemImage: "key") {
      ApprovalBannerView()

      CockpitPanel(title: "Trust Root", systemImage: "key") {
        StatusLine(title: "backend", value: store.trustStatus?.backend ?? "unknown", systemImage: "externaldrive")
        StatusLine(title: "service", value: store.trustStatus?.service ?? "n/a", systemImage: "lock")
        StatusLine(title: "account", value: store.trustStatus?.account ?? "n/a", systemImage: "person.crop.circle")
        StatusLine(title: "fingerprint", value: store.trustStatus?.fingerprint ?? "not initialized", systemImage: "signature", tint: .blue)
      }

      CockpitPanel(title: "Verification", systemImage: "checkmark.seal") {
        HStack {
          Button("Rotate Key") {
            Task { await store.rotateTrust() }
          }
          TextField("Run ID", text: $store.trustRunId)
            .textFieldStyle(.roundedBorder)
          Button("Verify Path") {
            Task { await store.verifyTrustPath() }
          }
        }
      }

      if let verification = store.trustVerification {
        CockpitPanel(title: "Signature Chain", systemImage: verification.valid ? "checkmark.shield" : "xmark.shield") {
          Label(verification.valid ? "Signature Chain Valid" : "Signature Chain Invalid", systemImage: verification.valid ? "checkmark.shield" : "xmark.shield")
            .foregroundStyle(verification.valid ? .green : .red)
          Text(verification.reason)
            .foregroundStyle(.secondary)
          Text("\(verification.checkedEvents) events checked")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
      }
    }
  }
}
