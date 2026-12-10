import SwiftUI

struct ResearchView: View {
  private let anchors = researchAnchors

  var body: some View {
    DetailScaffold(title: "Research", systemImage: "text.book.closed") {
      Text("Each research claim maps to something visible in the Agent Firewall: a blocked event, signed path, quarantine decision, sandbox proof, or gauntlet signal.")
        .foregroundStyle(.secondary)

      LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 14)], spacing: 14) {
        ForEach(anchors) { anchor in
          CockpitPanel(title: anchor.title, systemImage: icon(for: anchor.category)) {
            Text(anchor.mechanism)
              .fixedSize(horizontal: false, vertical: true)
            Text(anchor.citation)
              .font(.caption)
              .foregroundStyle(.secondary)
              .textSelection(.enabled)
            HStack {
              Link(destination: URL(string: anchor.url)!) {
                Label(anchor.category, systemImage: "arrow.up.right")
              }
              Text("Visible in Cockpit and Paths")
                .font(.caption)
                .foregroundStyle(.secondary)
            }
          }
        }
      }
    }
  }

  private func icon(for category: String) -> String {
    switch category {
    case "Reliability": return "chart.line.uptrend.xyaxis"
    case "Governance": return "checkmark.shield"
    case "Tools": return "wrench.and.screwdriver"
    case "Memory": return "brain.head.profile"
    case "Evals": return "target"
    default: return "text.book.closed"
    }
  }
}
