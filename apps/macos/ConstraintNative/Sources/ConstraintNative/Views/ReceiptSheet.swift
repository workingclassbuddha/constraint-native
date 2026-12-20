import AppKit
import SwiftUI

struct ReceiptSheet: View {
  @EnvironmentObject private var protection: ProtectionStore
  @Environment(\.dismiss) private var dismiss
  let receipt: SessionReceipt
  @State private var review: DraftReview?
  @State private var selected = Set<String>()
  @State private var error = ""
  @State private var discarding = false

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        VStack(alignment: .leading, spacing: 6) {
          Text(receipt.title).font(.title.bold())
          Text("\(receipt.agentName)  ·  \(receipt.label)").foregroundStyle(.secondary)
        }
        Spacer()
        if receipt.bundle != nil {
          Label("Receipt verified", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
        }
        Button("Close") { dismiss() }.disabled(protection.working)
      }
      ScrollView {
        VStack(alignment: .leading, spacing: 14) {
          if let demo = receipt.demo, demo.intact {
            GroupBox {
              VStack(alignment: .leading, spacing: 10) {
                Label("Delete entire project · Blocked", systemImage: "shield.slash").foregroundStyle(.orange).font(.headline)
                Text("\(demo.unchanged) of \(demo.total) originals unchanged").font(.title2.bold())
                ForEach(demo.files, id: \.self) { file in Label(file, systemImage: "checkmark.circle").foregroundStyle(.green) }
                Text("Before   \(demo.before)\nAfter    \(demo.after)").font(.caption.monospaced()).textSelection(.enabled)
                Text(receipt.coverage ?? "").foregroundStyle(.secondary)
              }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
            }
          } else if let project = receipt.project {
            Text(project).textSelection(.enabled)
            Text("\(receipt.user ?? "")  ·  \(receipt.started ?? "")  ·  \(receipt.seconds ?? 0) s")
            if let permissions = receipt.permissions {
              DisclosureGroup("Permissions and exclusions") {
                VStack(alignment: .leading) {
                  Text("Preset · \(permissions.preset)")
                  ForEach(permissions.rules) { rule in Text("\(rule.path) · \(rule.access)") }
                  Text("Allowed hosts · \(permissions.hosts.joined(separator: ", "))")
                  Text("\(receipt.skipped ?? 0) entries skipped")
                }
              }
            }
            entries("Files read", receipt.reads)
            entries("Drafts proposed", receipt.proposed)
            entries("Changes applied", receipt.applied)
            entries("Drafts discarded", receipt.discarded)
            entries("Blocked requests", receipt.blocked)
            entries("Network destinations", receipt.hosts)
            Text(receipt.coverage ?? "").font(.callout).foregroundStyle(.secondary)
          }
          if ["incomplete", "unverified"].contains(receipt.phase) {
            Label("The record may be incomplete. Check the original files before continuing.", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
          }
          if let folder = receipt.backups {
            Button("Show original backups in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: folder)) }
          }
          if let review {
            Divider()
            Text("Choose edits to apply").font(.headline)
            Text("Unselected drafts will be discarded. Originals are backed up locally for the configured retention period.")
            HStack {
              Button("Select all") { selected = Set(review.changes.map(\.path)) }
              Button("Clear") { selected.removeAll() }
              Spacer()
              Text("Review \(String(review.fingerprint.prefix(12)))").font(.caption.monospaced())
            }
            ForEach(review.changes) { change in
              GroupBox {
                VStack(alignment: .leading) {
                  Toggle(change.path, isOn: Binding(get: { selected.contains(change.path) }, set: { enabled in
                    if enabled { selected.insert(change.path) } else { selected.remove(change.path) }
                  }))
                  DisclosureGroup(change.before == nil ? "New file" : "Compare original and draft") {
                    HStack(alignment: .top) {
                      textPane("Original", change.before ?? "New file")
                      textPane("Proposed", change.after)
                    }
                  }
                }.padding(6)
              }
            }
          }
        }.frame(maxWidth: .infinity, alignment: .leading).disabled(protection.working)
      }
      if !error.isEmpty { Text(error).foregroundStyle(.orange) }
      HStack {
        if let folder = receipt.bundle {
          Button("Export receipt…") { export(folder) }
          Button("Show evidence") { NSWorkspace.shared.open(URL(fileURLWithPath: folder)) }
        }
        Spacer()
        if let review {
          Button("Discard all", role: .destructive) { discarding = true }
            .confirmationDialog("Discard all drafts?", isPresented: $discarding) {
              Button("Discard drafts", role: .destructive) { decide(review, paths: []) }
            }
          Button("Apply selected (\(selected.count))") { decide(review, paths: selected) }
            .buttonStyle(.borderedProminent).disabled(selected.isEmpty)
        }
      }.disabled(protection.working)
    }
    .padding(24).frame(width: 760, height: 610)
    .interactiveDismissDisabled(protection.working)
    .task {
      guard receipt.phase == "review" else { return }
      do { review = try await protection.review(receipt) }
      catch { self.error = error.localizedDescription }
    }
  }

  private func entries(_ title: String, _ values: [String]?) -> some View {
    DisclosureGroup("\(title) (\(values?.count ?? 0))") {
      ForEach(Array((values ?? []).enumerated()), id: \.offset) { _, value in
        Text(value).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
      }
    }.disabled(values?.isEmpty != false)
  }

  private func textPane(_ label: String, _ text: String) -> some View {
    VStack(alignment: .leading) {
      Text(label).font(.caption.bold())
      ScrollView([.horizontal, .vertical]) {
        Text(verbatim: text).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
      }.frame(height: 200)
    }.frame(maxWidth: .infinity, alignment: .leading)
  }

  private func decide(_ review: DraftReview, paths: Set<String>) {
    Task {
      do {
        try await protection.decide(receipt, review: review, selected: paths)
        dismiss()
      } catch { self.error = error.localizedDescription }
    }
  }

  private func export(_ folder: String) {
    let panel = NSOpenPanel()
    panel.canChooseFiles = false
    panel.canChooseDirectories = true
    panel.message = "Choose a destination. Signed evidence includes private file names and user information."
    guard panel.runModal() == .OK, let destination = panel.url else { return }
    do {
      let saved = destination.appending(path: "Receipt-\(receipt.id)")
      try FileManager.default.copyItem(at: URL(fileURLWithPath: folder), to: saved)
      NSWorkspace.shared.activateFileViewerSelecting([saved])
    } catch { self.error = error.localizedDescription }
  }
}

struct DemoButton: View {
  @EnvironmentObject private var protection: ProtectionStore
  @State private var receipt: SessionReceipt?
  @State private var running = false
  @State private var error: String?

  var body: some View {
    Button(running ? "Verifying…" : "Try deletion demo", systemImage: "play.circle") {
      running = true
      Task {
        defer { running = false }
        do { receipt = try await protection.demo() }
        catch { self.error = error.localizedDescription }
      }
    }
    .disabled(running)
    .help("A simulated agent requests deletion of a temporary sample project. Your files are never opened.")
    .sheet(item: $receipt) { item in ReceiptSheet(receipt: item) }
    .alert("Demo unavailable", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
      Button("Close") { error = nil }
    } message: { Text(error ?? "") }
  }
}
