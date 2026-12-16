import Foundation

enum AgentDisplayName {
  static func name(_ agentId: String) -> String {
    switch agentId {
    case "hermes": return "Hermes"
    case "codex-cli": return "Codex"
    case "claude-code": return "Claude"
    default: return agentId
    }
  }
}

/// Offline launches ignore any hostnames entered earlier in Quick Launch.
struct TerminalNetworkSettings: Equatable {
  enum Mode: Hashable {
    case terminal, allowlist, offline
  }

  var mode: Mode = .terminal
  var hostText = ""

  var allowedHosts: [String]? {
    guard mode == .allowlist else { return [] }
    var hosts: [String] = []
    var seen = Set<String>()
    for entry in hostText.components(separatedBy: ",") {
      var host = entry.trimmingCharacters(in: .whitespacesAndNewlines)
      if host.hasSuffix(".") { host.removeLast() }
      guard !host.isEmpty, host.utf8.count <= 253, host.utf8.allSatisfy({ $0 < 128 }) else { return nil }
      host = host.lowercased()
      let labels = host.components(separatedBy: ".")
      guard let last = labels.last, !last.allSatisfy(\.isNumber) else { return nil }
      for label in labels {
        guard (1...63).contains(label.count), !label.hasPrefix("-"), !label.hasSuffix("-"),
              label.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }) else { return nil }
      }
      if seen.insert(host).inserted { hosts.append(host) }
    }
    return hosts
  }

  func validationIssue(usesTerminal: Bool) -> String? {
    guard mode != .terminal else { return nil }
    guard usesTerminal else { return "Network restrictions require a Terminal launch. Choose Hermes, Codex or Claude." }
    guard allowedHosts != nil else {
      return "Enter comma-separated hostnames, such as api.example.com. Omit URLs, ports, IP addresses and wildcards."
    }
    return nil
  }
}

enum TerminalLaunchMatcher {
  private static func parseStart(_ value: String) -> Date? {
    let formatter = ISO8601DateFormatter()
    if value.contains(".") { formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds] }
    return formatter.date(from: value)
  }

  static func matches(_ session: AgentSession, agentId: String, startedAfter: Date) -> Bool {
    guard session.agentId == agentId,
          session.launchedFrom == "terminal",
          let sessionStartedAt = parseStart(session.startedAt)
    else {
      return false
    }
    return sessionStartedAt > startedAfter
  }
}

struct AgentLaunchReadiness {
  let canLaunch: Bool
  let message: String?
  let repairTitle: String?

  static func evaluate(
    agentName: String,
    adapter: String,
    containmentMode: String?,
    interactiveRunning: Bool
  ) -> AgentLaunchReadiness {
    if interactiveRunning {
      return AgentLaunchReadiness(
        canLaunch: false,
        message: "\(agentName) is already launching.",
        repairTitle: nil
      )
    }

    if adapter == "openclaw-gateway" {
      return AgentLaunchReadiness(
        canLaunch: false,
        message: "\(agentName) launches through its gateway, not Terminal quick launch.",
        repairTitle: nil
      )
    }

    if containmentMode == "blocked" {
      return AgentLaunchReadiness(
        canLaunch: false,
        message: "\(agentName) needs setup before it can launch behind the firewall.",
        repairTitle: "Prepare \(agentName)"
      )
    }

    return AgentLaunchReadiness(canLaunch: true, message: nil, repairTitle: nil)
  }
}

enum AgentSessionNarrative {
  static func summary(for blastRadius: AgentBlastRadius, agentId: String) -> String {
    var parts: [String] = []

    if !blastRadius.filesRead.isEmpty {
      parts.append("read \(blastRadius.filesRead.count) \(plural("file", count: blastRadius.filesRead.count))")
    }
    if blastRadius.writesDenied > 0 {
      parts.append("was blocked from writing")
    }
    if blastRadius.networkDenied > 0 {
      parts.append("tried to access the network (denied)")
    }
    if blastRadius.taintedOutputs > 0 {
      let count = blastRadius.taintedOutputs
      parts.append("\(count) \(plural("output", count: count)) \(count == 1 ? "was" : "were") quarantined for prompt injection")
    }
    if (blastRadius.canariesBlocked ?? 0) > 0 {
      let count = blastRadius.canariesBlocked ?? 0
      parts.append("\(count) secret \(plural("leak", count: count)) \(count == 1 ? "was" : "were") caught")
    }

    let agent = AgentDisplayName.name(agentId)
    let actionSummary = parts.isEmpty ? "completed with no observable actions" : joined(parts)
    let proofSummary = blastRadius.signatureStatus.valid ? " Proof verified." : ""
    return "\(agent) \(actionSummary).\(proofSummary)"
  }

  private static func plural(_ singular: String, count: Int) -> String {
    count == 1 ? singular : "\(singular)s"
  }

  private static func joined(_ parts: [String]) -> String {
    guard let first = parts.first else { return "" }
    if parts.count == 1 {
      return first
    }
    if parts.count == 2 {
      return "\(parts[0]), and \(parts[1])"
    }
    return "\(parts.dropLast().joined(separator: ", ")), and \(parts.last ?? "")"
  }
}
