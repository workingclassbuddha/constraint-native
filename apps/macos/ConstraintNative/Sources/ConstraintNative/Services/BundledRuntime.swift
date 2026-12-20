import Foundation

/// Installed-app mode.
///
/// The bundle ships the runtime's Python sources read-only. The runtime writes its state under its root
/// (`<root>/.cna`, the SQLite database, capsules), so it must never run from inside the signed bundle:
/// that fails for users who cannot write to /Applications and breaks the bundle's code seal.
/// On launch the app copies the sources to a per-user runtime home, and `install-runtime.sh` (shipped in
/// the bundle) creates the Python environment at `<home>/.venv`, which `RuntimeProcess` already prefers.
///
/// The home sits beside the state/trust directory (`~/Library/Application Support/ConstraintNative`),
/// never inside it, so the signing key is not under the workspace root that agents' capsules live in.
enum BundledRuntime {
  static let installScriptName = "install-runtime.sh"
  private static let stagedNames = ["services", "plugins", "bin", "scripts"]

  static func defaultHome(environment: [String: String] = ProcessInfo.processInfo.environment) -> URL {
    if let configured = environment["CNA_RUNTIME_HOME"], !configured.isEmpty {
      return URL(fileURLWithPath: configured, isDirectory: true).standardizedFileURL
    }
    return FileManager.default.homeDirectoryForCurrentUser
      .appending(path: "Library/Application Support/ConstraintNative Runtime", directoryHint: .isDirectory)
      .standardizedFileURL
  }

  static func containsRuntime(_ root: URL) -> Bool {
    FileManager.default.fileExists(atPath: root.appending(path: "services/runtime/runtime/api/__init__.py").path)
  }

  /// Replace `services/`, `plugins/`, `bin/` and `scripts/` in `home` with the bundle's copies, keeping `.venv` and `.cna`.
  @discardableResult
  static func stage(from resources: URL, into home: URL) throws -> URL {
    let manager = FileManager.default
    try manager.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    for name in stagedNames {
      let source = resources.appending(path: name)
      guard manager.fileExists(atPath: source.path) else { continue }
      let target = home.appending(path: name)
      let staging = home.appending(path: ".\(name).staging")
      try? manager.removeItem(at: staging)
      try manager.copyItem(at: source, to: staging)
      if manager.fileExists(atPath: target.path) {
        try manager.removeItem(at: target)
      }
      try manager.moveItem(at: staging, to: target)
    }
    let embedded = resources.appending(path: "python/bin/python3")
    if manager.isExecutableFile(atPath: embedded.path) {
      try (embedded.path + "\n").write(to: home.appending(path: "scripts/embedded-python"), atomically: true, encoding: .utf8)
    }
    return home
  }

  static var embeddedPython: URL? {
    guard let python = Bundle.main.resourceURL?.appending(path: "python/bin/python3"),
          FileManager.default.isExecutableFile(atPath: python.path) else { return nil }
    return python
  }

  static func isInstalled(in home: URL) -> Bool {
    embeddedPython != nil || FileManager.default.isExecutableFile(atPath: home.appending(path: ".venv/bin/python").path)
  }

  static func notInstalledMessage(resources: URL) -> String {
    let script = resources.appending(path: installScriptName).path
    return "Runtime not installed. In Terminal run: \"\(script)\" then click Start Runtime (the play button)."
  }
}
