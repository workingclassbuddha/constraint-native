import AppKit
import Foundation
import Security
import ServiceManagement
import SwiftUI
import UserNotifications

struct ProjectRule: Codable, Identifiable, Equatable {
  var path: String
  var access: String
  var id: String { path }
}

struct ProjectPermissions: Codable, Equatable {
  var root = ""
  var preset = "review"
  var rules: [ProjectRule] = []
  var hosts = ["api.anthropic.com"]
  var retention = 90
  var agent = "claude-code"

  var isCodex: Bool { agent == "codex-cli" }
  var executable: String { isCodex ? "codex" : "claude" }
  var name: String { isCodex ? "Codex CLI" : "Claude Code" }
  var provider: String { isCodex ? "OpenAI" : "Anthropic" }
  var defaultHost: String { isCodex ? "api.openai.com" : "api.anthropic.com" }

  var normalized: Self {
    var value = self
    if preset != "custom" {
      value.hosts = [defaultHost]
      value.rules = rules.map { ProjectRule(path: $0.path, access: $0.access == "block" ? "block" : preset == "read" ? "read" : "draft") }
    }
    return value
  }
}

struct ProjectPreview: Decodable {
  let count: Int
  let skipped: Int
  let paths: [String]
}

struct DemoEvidence: Decodable {
  let before, after: String
  let total, unchanged: Int
  let files: [String]
  var intact: Bool { before == after && total > 0 && unchanged == total && files.count == total }
}

struct SessionReceipt: Decodable, Identifiable {
  let demo: DemoEvidence?
  let agent: String?
  var agentName: String { agent ?? permissions?.name ?? "Session" }
  let id: String
  let phase: String
  let bundle, project, user, started, coverage, backups: String?
  let seconds, skipped: Int?
  let permissions: ProjectPermissions?
  let reads, proposed, blocked, hosts, applied, discarded: [String]?

  var title: String {
    guard let project else { return agentName }
    return URL(fileURLWithPath: project).lastPathComponent
  }

  var label: String {
    switch phase {
    case "demo": return "Deletion demo"
    case "active": return "Protected session"
    case "starting": return "Checking protection"
    case "review": return "Review changes"
    case "applied": return "Changes applied"
    case "applying": return "Saving changes"
    case "discarded": return "Drafts discarded"
    case "finished": return "Finished"
    case "unverified": return "Verification failed"
    default: return "Incomplete"
    }
  }

  func matches(_ query: String) -> Bool {
    let paths = [reads, proposed, applied, discarded, blocked, hosts].compactMap { $0 }.flatMap { $0 }
    return query.isEmpty || ([agentName, title, project ?? "", user ?? "", started ?? "", label] + paths)
      .contains { $0.localizedCaseInsensitiveContains(query) }
  }
}

struct DraftReview: Decodable, Identifiable {
  struct Change: Decodable, Identifiable {
    let path: String
    let before: String?
    let after: String
    var id: String { path }
  }
  let root, fingerprint: String
  let changes: [Change]
  var id: String { fingerprint }
}

struct ProtectionStatus: Decodable {
  let profile: ProjectPermissions?
  let supported: Bool
  let agents: [String: String?]
  let history: [SessionReceipt]
  let fingerprint: String
  func detected(_ executable: String) -> Bool { (agents[executable] ?? nil) != nil }
  var hasClaude: Bool { detected("claude") }
  var suggested: ProjectPermissions {
    if let profile { return profile }
    var initial = ProjectPermissions()
    if !hasClaude && detected("codex") {
      initial.agent = "codex-cli"
      initial.hosts = [initial.defaultHost]
    }
    return initial
  }
}

private struct BridgeFailure: LocalizedError {
  let message: String
  var errorDescription: String? { message }
}

enum ProtectionBridge {
  static func python(_ root: URL) -> URL {
    if let embedded = BundledRuntime.embeddedPython { return embedded }
    return root.appending(path: ".venv/bin/python")
  }

  static func terminalCommand(root: URL, fingerprint: String) -> String {
    func quote(_ value: String) -> String { "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'" }
    let runner = quote(python(root).path)
    let sources = quote(root.appending(path: "services/runtime").path)
    return "cd \(quote(root.path)) && /usr/bin/env -i HOME=\"$HOME\" TERM=\"$TERM\" LANG=en_US.UTF-8 PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=\(sources) \(runner) -Ps -m runtime.pilot run \(quote(fingerprint))"
  }

  static func invoke(root: URL, command: String, input: Data) async throws -> Data {
    try await Task.detached(priority: .utility) {
      let process = Process()
      let output = Pipe()
      let errors = Pipe()
      let payload = Pipe()
      process.executableURL = python(root)
      process.currentDirectoryURL = root
      process.arguments = ["-Ps", "-m", "runtime.pilot", command]
      process.environment = [
        "PYTHONPATH": root.appending(path: "services/runtime").path,
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
      ]
      process.standardOutput = output
      process.standardError = errors
      process.standardInput = payload
      try process.run()
      try payload.fileHandleForWriting.write(contentsOf: input)
      try payload.fileHandleForWriting.close()
      let data = output.fileHandleForReading.readDataToEndOfFile()
      let detail = errors.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      guard process.terminationStatus == 0 else {
        throw BridgeFailure(message: String(decoding: detail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
      }
      return data
    }.value
  }
}

enum ProviderKey {
  static func query(_ profile: ProjectPermissions) -> [String: Any] { [
    kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.constraintnative." + profile.executable,
    kSecAttrAccount as String: "api-key"
  ] }

  static func exists(_ profile: ProjectPermissions) -> Bool {
    SecItemCopyMatching(query(profile) as CFDictionary, nil) == errSecSuccess
  }

  static func save(_ key: String, for profile: ProjectPermissions) throws {
    let query = Self.query(profile)
    guard !key.isEmpty else { throw BridgeFailure(message: "Enter an API key.") }
    let values: [String: Any] = [kSecValueData as String: Data(key.utf8)]
    let result = exists(profile) ? SecItemUpdate(query as CFDictionary, values as CFDictionary)
      : SecItemAdd(query.merging(values) { _, new in new } as CFDictionary, nil)
    guard result == errSecSuccess else { throw BridgeFailure(message: "Keychain did not save this API key.") }
  }
}

@MainActor
final class ProtectionStore: ObservableObject {
  @Published var status: ProtectionStatus?
  @Published var issue: String?
  @Published var setup = false
  @Published var advanced = false
  @Published var currentReceipt: SessionReceipt?
  @Published var working = false
  @Published var savedKeys = Set<String>()
  @Published var login = SMAppService.mainApp.status == .enabled
  @Published var notice = ""
  private let root: URL
  private var polling = false
  private var seen: [String: String] = [:]
  private var monitor: Task<Void, Never>?

  init(root: URL) { self.root = root }

  var receipts: [SessionReceipt] { status?.history ?? [] }
  var pending: [SessionReceipt] { receipts.filter { $0.phase == "review" } }
  var active: Bool { receipts.contains { $0.phase == "active" } }
  var ready: Bool {
    guard let status, let profile = status.profile else { return false }
    return status.supported && status.detected(profile.executable) && savedKeys.contains(profile.agent)
  }
  var headline: String {
    if active { return "Protected session active" }
    if status == nil { return issue == nil ? "Checking protection" : "Protection unavailable" }
    if !ready { return "Setup required" }
    return "Ready to launch"
  }

  func start() {
    guard monitor == nil else { return }
    monitor = Task { [weak self] in
      while !Task.isCancelled {
        await self?.refresh()
        try? await Task.sleep(for: .seconds(6))
      }
    }
  }

  func refresh() async {
    guard !polling else { return }
    polling = true
    defer { polling = false }
    do {
      let data = try await ProtectionBridge.invoke(root: root, command: "status", input: Data("{}".utf8))
      let next = try JSONDecoder().decode(ProtectionStatus.self, from: data)
      if status == nil && next.profile == nil { setup = true }
      if status != nil {
        for item in next.history where ["review", "incomplete", "unverified"].contains(item.phase) && seen[item.id] != item.phase {
          notify(item.phase == "review" ? "Changes are ready for review." : "A session needs attention. Check its receipt.")
        }
      } else { issue = nil }
      seen = Dictionary(uniqueKeysWithValues: next.history.map { ($0.id, $0.phase) })
      status = next
      savedKeys = Set(["codex-cli", "claude-code"].filter { ProviderKey.exists(ProjectPermissions(agent: $0)) })
      if let currentReceipt { self.currentReceipt = receipts.first { $0.id == currentReceipt.id } }
    } catch {
      if status != nil { notify("Protection status unavailable. Check the runtime.") }
      status = nil
      issue = error.localizedDescription
    }
  }

  func check(_ profile: ProjectPermissions, save: Bool) async throws -> ProjectPreview {
    let input = try JSONEncoder().encode(profile.normalized)
    let data = try await ProtectionBridge.invoke(root: root, command: save ? "save" : "preview", input: input)
    let result = try JSONDecoder().decode(ProjectPreview.self, from: data)
    if save {
      await refresh()
      setup = false
      issue = nil
    }
    return result
  }

  func demo() async throws -> SessionReceipt {
    let data = try await ProtectionBridge.invoke(root: root, command: "demo", input: Data())
    let receipt = try JSONDecoder().decode(SessionReceipt.self, from: data)
    guard receipt.demo?.intact == true, receipt.blocked?.count == 1, receipt.bundle != nil else {
      throw BridgeFailure(message: "The sample project could not be verified.")
    }
    await refresh()
    return receipt
  }

  func launch() {
    guard ready, let status else { setup = true; return }
    issue = nil
    let command = ProtectionBridge.terminalCommand(root: root, fingerprint: status.fingerprint)
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    process.arguments = ["-e", "tell application \"Terminal\" to do script \(AppStore.appleScriptStringLiteral(command))",
                         "-e", "tell application \"Terminal\" to activate"]
    process.terminationHandler = { [weak self] result in
      if result.terminationStatus != 0 {
        Task { @MainActor in self?.issue = "Allow Terminal automation in System Settings → Privacy & Security → Automation." }
      }
    }
    do { try process.run() } catch { issue = error.localizedDescription }
  }

  func review(_ receipt: SessionReceipt) async throws -> DraftReview {
    let data = try await ProtectionBridge.invoke(root: root, command: "review", input: JSONEncoder().encode(["id": receipt.id]))
    return try JSONDecoder().decode(DraftReview.self, from: data)
  }

  func decide(_ receipt: SessionReceipt, review: DraftReview, selected: Set<String>) async throws {
    working = true
    defer { working = false }
    let input = try JSONSerialization.data(withJSONObject: ["id": receipt.id, "fingerprint": review.fingerprint, "selected": selected.sorted()] as [String: Any])
    _ = try await ProtectionBridge.invoke(root: root, command: "decide", input: input)
    await refresh()
  }

  func toggleLogin() {
    do {
      if login { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() }
      login = SMAppService.mainApp.status == .enabled
      if !login && SMAppService.mainApp.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
    } catch { issue = error.localizedDescription }
  }

  private func notify(_ text: String) {
    notice = text
    let content = UNMutableNotificationContent()
    content.title = "Constraint Native"
    content.body = text
    UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)) { _ in }
  }
}
