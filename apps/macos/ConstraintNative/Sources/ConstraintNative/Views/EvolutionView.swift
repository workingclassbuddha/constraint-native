import SwiftUI

struct EvolutionView: View {
  var body: some View {
    DetailScaffold(title: "Evolution", systemImage: "arrow.triangle.branch") {
      CockpitPanel(title: "Promotion Pipeline", systemImage: "arrow.triangle.branch") {
        HStack(spacing: 10) {
          ForEach(["Discover", "Propose", "Quarantine", "Gauntlet", "Sign", "Activate", "Monitor", "Rollback"], id: \.self) { step in
            VStack(spacing: 6) {
              Image(systemName: step == "Quarantine" ? "lock.shield" : "circle")
                .foregroundStyle(step == "Quarantine" ? .orange : .secondary)
              Text(step)
                .font(.caption)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            }
            .frame(maxWidth: .infinity, minHeight: 62)
            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 8))
          }
        }
      }

      CockpitPanel(title: "Activation Proof", systemImage: "doc.badge.gearshape") {
        StatusLine(title: "artifact", value: "required", systemImage: "shippingbox")
        StatusLine(title: "trace path", value: "required", systemImage: "point.3.connected.trianglepath.dotted")
        StatusLine(title: "policy report", value: "required", systemImage: "checkmark.shield")
        StatusLine(title: "gauntlet", value: "required", systemImage: "target")
        StatusLine(title: "rollback", value: "required", systemImage: "arrow.uturn.backward")
      }

      ContentUnavailableView("No Evolution Proposals", systemImage: "arrow.triangle.branch", description: Text("Self-evolved skills, plugins, prompts, evals, and runtime branches appear here after quarantine."))
    }
  }
}
