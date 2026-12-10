import SwiftUI

struct RunsView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Runs", systemImage: "play.rectangle") {
      CockpitPanel(title: "Runtime", systemImage: "server.rack") {
        StatusLine(title: "status", value: store.runtimeHealth?.status ?? "offline", systemImage: "dot.radiowaves.left.and.right", tint: store.runtimeConnected ? .green : .orange)
        StatusLine(title: "mode", value: store.runtimeHealth?.mode ?? "n/a", systemImage: "cpu")
        StatusLine(title: "sqlite", value: store.runtimeHealth?.sqlite ?? "not connected", systemImage: "cylinder")
      }

      CockpitPanel(title: "Run-backed Paths", systemImage: "play.rectangle") {
        ForEach(store.pathIndex.filter { $0.category == "run" }.prefix(10)) { item in
          Button {
            store.selection = .paths
            Task { await store.selectPath(item.pathKey) }
          } label: {
            HStack {
              Text(item.pathKey)
                .font(.system(.caption, design: .monospaced))
              Spacer()
              Text("\(item.eventCount) events")
                .foregroundStyle(.secondary)
            }
          }
          .buttonStyle(.plain)
          Divider()
        }
      }
    }
  }
}
