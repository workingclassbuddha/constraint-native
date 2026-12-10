import SwiftUI

struct MemoryView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Memory", systemImage: "brain.head.profile") {
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 12)], spacing: 12) {
        MetricTile(title: "Records", value: "\(store.memoryRecords.count)", systemImage: "brain.head.profile", tint: .blue)
        MetricTile(title: "Clean", value: "\(store.memoryRecords.filter { $0.taintStatus == "clean" }.count)", systemImage: "checkmark.shield", tint: .green)
        MetricTile(title: "Tainted", value: "\(store.taintedMemoryCount)", systemImage: "exclamationmark.triangle", tint: store.taintedMemoryCount == 0 ? .green : .orange)
      }

      if store.memoryRecords.isEmpty {
        ContentUnavailableView("No Memory", systemImage: "brain.head.profile", description: Text("Approved plugin facts and audited records appear here."))
      } else {
        CockpitPanel(title: "Audited Records", systemImage: "list.bullet.rectangle") {
          ForEach(store.memoryRecords) { memory in
            MemoryRowView(memory: memory)
            Divider()
          }
        }
      }
    }
  }
}

struct MemoryRowView: View {
  @EnvironmentObject private var store: AppStore
  let memory: MemoryRecord

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Label(memory.kind, systemImage: memory.taintStatus == "clean" ? "checkmark.shield" : "exclamationmark.triangle")
          .foregroundStyle(memory.taintStatus == "clean" ? Color.secondary : Color.orange)
        Spacer()
        Text(memory.taintStatus)
          .font(.caption)
          .foregroundStyle(.secondary)
        Button("Quarantine") {
          Task { await store.quarantine(memory) }
        }
        .disabled(memory.taintStatus == "quarantined")
      }
      Text(memory.key)
        .font(.headline)
      Text(memory.value)
        .font(.caption)
        .foregroundStyle(.secondary)
        .lineLimit(3)
      HStack {
        Text("confidence \(memory.confidence.formatted(.number.precision(.fractionLength(2))))")
        Text(memory.sourcePath ?? "no source")
      }
      .font(.caption2)
      .foregroundStyle(.tertiary)
    }
    .padding(.vertical, 4)
  }
}
