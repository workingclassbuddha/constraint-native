import Foundation

struct RuntimeLaunchOptions: Equatable {
  var allowLiveHermesRuns = false
}

final class RuntimeProcess {
  private var process: Process?
  private var logHandle: FileHandle?
  private(set) var localAPIToken: String?

  deinit {
    stop()
  }

  var isRunning: Bool {
    process?.isRunning == true
  }

  func start(repoRoot: URL, port: Int, options: RuntimeLaunchOptions = RuntimeLaunchOptions()) throws {
    if isRunning { return }
    let process = Process()
    let python = pythonExecutable(repoRoot: repoRoot)
    let logURL = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "constraint-native-runtime.log")
    FileManager.default.createFile(atPath: logURL.path, contents: nil)
    let handle = try FileHandle(forWritingTo: logURL)
    handle.seekToEndOfFile()
    process.executableURL = python
    process.arguments = [
      "-m",
      "uvicorn",
      "runtime.api:app",
      "--app-dir",
      "services/runtime",
      "--host",
      "127.0.0.1",
      "--port",
      "\(port)"
    ]
    process.currentDirectoryURL = repoRoot
    var environment = ProcessInfo.processInfo.environment
    let apiToken = UUID().uuidString
    var pythonPath = [repoRoot.appending(path: "services/runtime").path]
    let venv = repoRoot.appending(path: ".venv")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    if BundledRuntime.embeddedPython == nil && FileManager.default.fileExists(atPath: venv.path) {
      environment["VIRTUAL_ENV"] = venv.path
      environment["PATH"] = "\(venv.appending(path: "bin").path):\(environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin")"
      if let sitePackages = venvSitePackages(repoRoot: repoRoot) {
        pythonPath.append(sitePackages.path)
      }
    }
    environment["CNA_SQLITE_PATH"] = repoRoot.appending(path: ".cna/runtime.sqlite3").path
    environment["CNA_WORKSPACE_ROOT"] = repoRoot.path
    environment["CNA_TRUST_BACKEND"] = "file"
    // No CNA_TRUST_PATH. The runtime keeps the signing key in the per-user state dir
    // (~/Library/Application Support/ConstraintNative/trust), outside the repo that agents can reach,
    // and migrates any legacy <repo>/.cna/trust.key there on first start.
    environment.removeValue(forKey: "CNA_TRUST_PATH")
    environment.removeValue(forKey: "CNA_GOVERNANCE_SIGNING_KEY")
    environment.removeValue(forKey: "CNA_ED25519_SIGNING_KEY")
    environment["CNA_LOCAL_API_TOKEN"] = apiToken
    if let strictRunner = strictRunnerExecutable(repoRoot: repoRoot) {
      environment["CNA_STRICT_RUNNER_PATH"] = strictRunner.path
    }
    environment["PYTHONPATH"] = pythonPath.joined(separator: ":")
    if options.allowLiveHermesRuns {
      environment["CNA_ENABLE_LIVE_HERMES"] = "1"
      environment["CNA_ENABLE_LIVE_CODEX"] = "1"
      environment["CNA_ENABLE_LIVE_CLAUDE"] = "1"
    } else {
      environment.removeValue(forKey: "CNA_ENABLE_LIVE_HERMES")
      environment.removeValue(forKey: "CNA_ENABLE_LIVE_CODEX")
      environment.removeValue(forKey: "CNA_ENABLE_LIVE_CLAUDE")
    }
    process.environment = environment
    let header = "\n--- Constraint Native runtime launch ---\npython: \(python.path)\nrepoRoot: \(repoRoot.path)\nport: \(port)\nliveHermes: \(options.allowLiveHermesRuns)\nPYTHONPATH: \(environment["PYTHONPATH"] ?? "")\nPATH: \(environment["PATH"] ?? "")\n"
    if let data = header.data(using: .utf8) {
      handle.write(data)
    }
    process.standardOutput = handle
    process.standardError = handle
    process.terminationHandler = { process in
      let footer = "\n--- runtime exited status=\(process.terminationStatus) reason=\(process.terminationReason.rawValue) ---\n"
      if let data = footer.data(using: .utf8) {
        handle.write(data)
      }
    }
    try process.run()
    self.process = process
    self.logHandle = handle
    self.localAPIToken = apiToken
  }

  func stop() {
    process?.terminate()
    process = nil
    localAPIToken = nil
    logHandle?.closeFile()
    logHandle = nil
  }

  private func pythonExecutable(repoRoot: URL) -> URL {
    if let embedded = BundledRuntime.embeddedPython { return embedded }
    let candidates = [
      repoRoot.appending(path: ".venv/bin/python"),
      repoRoot.appending(path: ".venv/bin/python3"),
      repoRoot.appending(path: ".venv/bin/python3.14"),
      URL(fileURLWithPath: "/opt/homebrew/bin/python3"),
      URL(fileURLWithPath: "/usr/local/bin/python3"),
      URL(fileURLWithPath: "/usr/bin/python3")
    ]
    for candidate in candidates {
      let resolved = candidate.resolvingSymlinksInPath()
      if FileManager.default.isExecutableFile(atPath: resolved.path) {
        return resolved
      }
    }
    return URL(fileURLWithPath: "/usr/bin/python3")
  }

  private func strictRunnerExecutable(repoRoot: URL) -> URL? {
    let bundleRunner = Bundle.main.bundleURL.appending(path: "Contents/MacOS/ConstraintNativeStrictRunner")
    let candidates = [
      bundleRunner,
      repoRoot.appending(path: "dist/Constraint Native.app/Contents/MacOS/ConstraintNativeStrictRunner"),
      repoRoot.appending(path: "apps/macos/ConstraintNative/.build/debug/ConstraintNativeStrictRunner")
    ]
    return candidates
      .map { $0.resolvingSymlinksInPath() }
      .first { FileManager.default.isExecutableFile(atPath: $0.path) }
  }

  private func venvSitePackages(repoRoot: URL) -> URL? {
    let lib = repoRoot.appending(path: ".venv/lib")
    guard let versions = try? FileManager.default.contentsOfDirectory(at: lib, includingPropertiesForKeys: nil) else {
      return nil
    }
    return versions
      .map { $0.appending(path: "site-packages") }
      .first { FileManager.default.fileExists(atPath: $0.path) }
  }
}
