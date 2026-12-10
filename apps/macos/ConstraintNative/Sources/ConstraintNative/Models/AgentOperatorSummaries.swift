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

enum TerminalLaunchMatcher {
  static func matches(_ session: AgentSession, agentId: String, startedAfter: Date) -> Bool {
    guard session.agentId == agentId,
          session.launchedFrom == "terminal",
          let sessionStartedAt = ISO8601DateFormatter().date(from: session.startedAt)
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
