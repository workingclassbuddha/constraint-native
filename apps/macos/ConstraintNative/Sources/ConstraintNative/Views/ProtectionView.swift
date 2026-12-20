import AppKit
import Security
import SwiftUI
import UserNotifications

struct ProtectionMenu: View {
  @EnvironmentObject private var protection: ProtectionStore
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    Text(protection.headline)
    Button("Start protected session") { protection.launch() }.disabled(!protection.ready)
    Divider()
    Button("Review changes (\(protection.pending.count))") {
      showHome()
      protection.currentReceipt = protection.pending.first
    }.disabled(protection.pending.isEmpty)
    Button("Recent receipts") { showHome() }
    Button("Permissions…") { showHome(); protection.setup = true }
    Divider()
    Button("Quit Constraint Native") { NSApp.terminate(nil) }
  }

  private func showHome() {
    protection.advanced = false
    protection.setup = false
    protection.currentReceipt = nil
    openWindow(id: "home")
    NSApp.activate(ignoringOtherApps: true)
  }
}

struct ProtectionHome: View {
  @EnvironmentObject private var protection: ProtectionStore
  @EnvironmentObject private var store: AppStore
  @State private var search = ""

  var body: some View {
    Group {
      if protection.advanced {
        VStack(spacing: 0) {
          HStack {
            Button("Back to protection", systemImage: "chevron.left") { protection.advanced = false }
            Text("Advanced sessions have separate permissions and recording coverage.").foregroundStyle(.secondary)
            Spacer()
          }.padding(12)
          ContentView()
        }
      } else {
        dashboard
          .sheet(isPresented: $protection.setup) {
            ProtectionSetup(initial: protection.status?.suggested ?? ProjectPermissions())
          }
          .sheet(item: $protection.currentReceipt) { receipt in ReceiptSheet(receipt: receipt) }
      }
    }
    .frame(minWidth: 740, minHeight: 540)
    .task { protection.start() }
  }

  private var dashboard: some View {
    VStack(alignment: .leading, spacing: 20) {
      HStack(spacing: 16) {
        Image(systemName: protection.active ? "checkmark.shield.fill" : "shield")
          .font(.system(size: 38)).foregroundStyle(protection.active ? Color.green : Color.accentColor)
        VStack(alignment: .leading, spacing: 5) {
          Text(protection.headline).font(.title2.bold())
          Text("Only sessions launched here use your saved protection settings.").foregroundStyle(.secondary)
        }
        Spacer()
        Button(protection.ready ? "Start protected session" : "Set up protection") { protection.launch() }
          .buttonStyle(.borderedProminent).controlSize(.large)
          .disabled(protection.status == nil)
      }
      if let issue = protection.issue {
        HStack {
          Label(issue, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).textSelection(.enabled)
          Spacer()
          Button("Retry") { protection.issue = nil; Task { await protection.refresh() } }
        }
      }
      if let profile = protection.status?.profile {
        GroupBox {
          HStack {
            Image(systemName: "folder.fill").font(.title2).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 4) {
              Text(profile.root).font(.headline).lineLimit(1).truncationMode(.middle)
              Text("\(profile.name)  ·  \(profile.preset == "read" ? "Read only" : profile.preset == "review" ? "Review changes" : "Custom")  ·  \(profile.hosts.joined(separator: ", "))").foregroundStyle(.secondary)
            }
            Spacer()
            Button("Permissions") { protection.setup = true }
          }.padding(10)
        }
      }
      if !protection.pending.isEmpty {
        Button("Review pending sessions (\(protection.pending.count))", systemImage: "doc.badge.clock") {
          protection.currentReceipt = protection.pending.first
        }
      }
      HStack {
        Text("Session receipts").font(.title3.bold())
        Spacer()
        TextField("Search files, projects or hosts", text: $search).frame(maxWidth: 240)
      }
      List(protection.receipts.filter { $0.matches(search) }) { item in
        Button {
          protection.currentReceipt = item
        } label: {
          HStack(spacing: 12) {
            Image(systemName: item.bundle == nil ? "doc" : "doc.text.magnifyingglass")
            VStack(alignment: .leading, spacing: 3) {
              Text(item.title).font(.headline)
              Text(item.started ?? item.agentName).foregroundStyle(.secondary).font(.caption)
            }
            Spacer()
            Text(item.label).foregroundStyle(["incomplete", "unverified"].contains(item.phase) ? Color.orange : Color.primary)
            Image(systemName: "chevron.right").foregroundStyle(.secondary)
          }.padding(.vertical, 6).contentShape(Rectangle())
        }.buttonStyle(.plain)
      }
      .listStyle(.inset)
      .overlay {
        if protection.receipts.isEmpty {
          ContentUnavailableView("No receipts yet", systemImage: "doc.text", description: Text("End a protected session to see what happened."))
        }
      }
      HStack {
        Toggle("Open at login", isOn: Binding(get: { protection.login }, set: { _ in protection.toggleLogin() }))
        Spacer()
        DemoButton()
        Button("Advanced") { store.completeFirstRun(); protection.advanced = true }
      }
    }.padding(26)
  }
}

struct ProtectionSetup: View {
  @EnvironmentObject private var protection: ProtectionStore
  @Environment(\.dismiss) private var dismiss
  @State private var profile: ProjectPermissions
  @State private var step: Int
  @State private var key = ""
  @State private var error = ""
  @State private var busy = false
  @State private var preview: ProjectPreview?
  @State private var hosts: String
  @State private var notifications = false

  init(initial: ProjectPermissions) {
    _profile = State(initialValue: initial)
    _step = State(initialValue: 0)
    _hosts = State(initialValue: initial.hosts.joined(separator: ", "))
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("STEP \(step + 1) OF 3").font(.caption.bold()).foregroundStyle(.secondary)
      Text(["Connect an agent", "Choose what your agent can see", "Choose protection"][step]).font(.title.bold())
      Group {
        switch step {
        case 0: connection
        case 1: selection
        default: permissions
        }
      }.disabled(busy)
      Spacer()
      if !error.isEmpty { Text(error).foregroundStyle(.orange).textSelection(.enabled) }
      HStack {
        Button("Cancel") { dismiss() }
        if step > 0 { Button("Back") { step -= 1; error = ""; preview = nil } }
        Spacer()
        if busy { ProgressView().controlSize(.small) }
        Button(step == 2 ? (preview == nil ? "Preview access" : "Save permissions") : "Continue") {
          Task { await advance() }
        }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
      }.disabled(busy)
    }
    .onChange(of: profile) { _, _ in preview = nil }
    .onChange(of: hosts) { _, _ in preview = nil }
    .padding(28).frame(width: 660, height: 580)
  }

  private var connection: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("See how a deletion is stopped with six sample files.").foregroundStyle(.secondary)
        Spacer()
        DemoButton()
      }
      Divider()
      Picker("Agent", selection: $profile.agent) {
        Text("Claude Code").tag("claude-code")
        Text("Codex CLI").tag("codex-cli")
      }.pickerStyle(.segmented)
      .onChange(of: profile.agent) { _, _ in
        key = ""
        hosts = profile.defaultHost
        error = ""
      }
      if protection.status?.detected(profile.executable) == true {
        Label("\(profile.name) detected", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
      } else {
        Link("Install \(profile.name) to launch ↗", destination: URL(string: profile.isCodex
          ? "https://developers.openai.com/codex/cli/" : "https://code.claude.com/docs/en/setup")!)
      }
      Text("Use \(profile.name) in Terminal. Your prompts and requested files can be sent to \(profile.provider). The receipt covers project tools and proxy destinations.")
      SecureField(protection.savedKeys.contains(profile.agent) ? "Replace saved key (optional)" : "\(profile.provider) API key", text: $key)
      Text("Uses API billing and Mac Keychain. Subscription logins are separate. No key is needed for the demo.").font(.callout).foregroundStyle(.secondary)
      if protection.savedKeys.contains(profile.agent) {
        Button("Remove saved \(profile.provider) key") {
          if SecItemDelete(ProviderKey.query(profile) as CFDictionary) == errSecSuccess {
            protection.savedKeys.remove(profile.agent)
          } else { error = "Could not remove this key from Keychain." }
        }
      }
      if protection.status?.supported != true { Text("Requires Apple silicon and the macOS sandbox.").foregroundStyle(.orange) }
    }
  }

  private var selection: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Choose a project folder. Narrow access to individual files or subfolders, or exclude private areas.")
      HStack {
        Button("Choose project…") { choose(root: true) }
        Text(profile.root).lineLimit(1).truncationMode(.middle)
      }
      if !profile.root.isEmpty {
        HStack {
          Button("Select files or folders…") { choose(root: false) }
          Button("Exclude…") { choose(root: false, exclude: true) }
          Button("Entire project") { profile.rules = [ProjectRule(path: ".", access: "draft")] + profile.rules.filter { $0.access == "block" } }
        }
        List {
          ForEach(profile.rules) { rule in
            HStack {
              Text(rule.path == "." ? "Entire project" : rule.path)
              Spacer()
              Text(rule.access == "block" ? "Excluded" : "Included").foregroundStyle(.secondary)
              Button("Remove") { profile.rules.removeAll { $0.path == rule.path } }
            }
          }
        }
        Text("Hidden files, links, detected secrets, binary files and files over 256 KiB are excluded. Check for sensitive data before sharing.").font(.callout)
      }
    }
  }

  private var permissions: some View {
    VStack(alignment: .leading, spacing: 12) {
      Picker("Permissions", selection: $profile.preset) {
        Text("Read only").tag("read")
        Text("Review changes").tag("review")
        Text("Custom").tag("custom")
      }.pickerStyle(.segmented).labelsHidden()
      Text(profile.preset == "read" ? "Your agent can read selected text. Drafts are disabled." : "Review drafts before anything touches your project. Deleting or renaming originals is blocked.")
      if profile.preset == "custom" {
        ScrollView {
          ForEach($profile.rules) { $rule in
            Picker(rule.path == "." ? "Project" : rule.path, selection: $rule.access) {
              Text("Read only").tag("read")
              Text("Draft edits").tag("draft")
              Text("Block").tag("block")
            }.frame(maxWidth: .infinity, alignment: .leading)
          }
        }.frame(maxHeight: 86)
        TextField("Approved hostnames, separated by commas", text: $hosts)
      } else { Label("Network limited to \(profile.defaultHost)", systemImage: "network") }
      Stepper("Keep receipts, drafts and backups for \(profile.retention) days", value: $profile.retention, in: 1...3650)
      Toggle("Enable notifications for review and protection failures", isOn: $notifications)
      if let preview {
        Text("\(preview.count) files available · \(preview.skipped) entries skipped").font(.headline)
        List(preview.paths, id: \.self) { Text($0).font(.system(.caption, design: .monospaced)) }
        Text("Folder permissions include future files. The selection is rechecked at launch.").font(.caption)
      }
    }
  }

  private func choose(root: Bool, exclude: Bool = false) {
    let panel = NSOpenPanel()
    panel.canChooseDirectories = true
    panel.canChooseFiles = !root
    panel.allowsMultipleSelection = !root
    panel.resolvesAliases = false
    if !root { panel.directoryURL = URL(fileURLWithPath: profile.root) }
    guard panel.runModal() == .OK, let folder = panel.url else { return }
    if root {
      profile.root = folder.resolvingSymlinksInPath().path
      profile.rules = [ProjectRule(path: ".", access: "draft")]
    } else {
      let prefix = profile.root + "/"
      guard panel.urls.allSatisfy({ $0.path.hasPrefix(prefix) }) else { error = "Keep selections inside your project."; return }
      if !exclude { profile.rules.removeAll { $0.path == "." } }
      for url in panel.urls {
        let path = String(url.path.dropFirst(prefix.count))
        profile.rules.removeAll { $0.path == path }
        profile.rules.append(ProjectRule(path: path, access: exclude ? "block" : "draft"))
      }
    }
    error = ""
  }

  private func advance() async {
    busy = true
    defer { busy = false }
    error = ""
    do {
      switch step {
      case 0:
        if !key.isEmpty {
          try ProviderKey.save(key.trimmingCharacters(in: .whitespacesAndNewlines), for: profile)
          protection.savedKeys.insert(profile.agent)
          key = ""
        }
        step += 1
      case 1:
        guard !profile.root.isEmpty, !profile.rules.isEmpty else { error = "Choose a project and at least one file or folder."; return }
        step += 1
      default:
        var value = profile
        value.hosts = hosts.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let saving = preview != nil
        let result = try await protection.check(value, save: saving)
        if saving {
          if notifications { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) }
          dismiss()
        } else { preview = result }
      }
    } catch { self.error = error.localizedDescription }
  }
}
