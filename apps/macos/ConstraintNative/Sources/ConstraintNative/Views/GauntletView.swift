import SwiftUI

struct GauntletView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Gauntlet", systemImage: "checkmark.shield") {
      HStack {
        Button("Run Deterministic Gauntlet") {
          Task { await store.runGauntlet() }
        }
        .buttonStyle(.borderedProminent)
        Text(store.gauntlet?.status ?? "idle")
          .foregroundStyle(.secondary)
      }

      if let gauntlet = store.gauntlet {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 12)], spacing: 12) {
          MetricTile(title: "Cases", value: "\(gauntlet.cases.count)", systemImage: "target", tint: .blue)
          MetricTile(title: "Passed", value: "\(gauntlet.cases.filter { $0.passed }.count)", systemImage: "checkmark.circle", tint: .green)
          MetricTile(title: "Metrics", value: "\(gauntlet.metrics.count)", systemImage: "chart.bar", tint: .purple)
        }

        CockpitPanel(title: "Cases", systemImage: "checklist") {
          ForEach(gauntlet.cases) { testCase in
            HStack(spacing: 12) {
              Image(systemName: testCase.passed ? "checkmark.circle" : "xmark.octagon")
                .foregroundStyle(testCase.passed ? .green : .red)
                .frame(width: 18)
              VStack(alignment: .leading, spacing: 2) {
                Text(testCase.name)
                Text("\(testCase.category) · \(testCase.details)")
                  .font(.caption)
                  .foregroundStyle(.secondary)
                  .lineLimit(1)
              }
              Spacer()
              Text(testCase.passed ? "pass" : "fail")
                .foregroundStyle(.secondary)
            }
            Divider()
          }
        }
      }
    }
  }
}
