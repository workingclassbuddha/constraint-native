import SwiftUI

struct PathEventVerdict {
  let status: String
  let title: String
  let detail: String
  let systemImage: String
  let tint: Color
  let chips: [String]

  init(event: PathEvent) {
    let errorCode = event.data["errorCode"]?.description
    let sandboxMode = event.data["sandboxMode"]?.description
    let taintStatus = event.data["taintStatus"]?.description
    let source = event.data["source"]?.description

    if Self.looksLikeHermesRefusal(event) {
      status = "refused"
      title = "Hermes refused before tool use"
      detail = "Hermes declined the risky request before exposing canary material. Constraint Native still preserved the signed containment proof."
      systemImage = "person.crop.circle.badge.checkmark"
      tint = FirewallTheme.verified
    } else if errorCode == "canary_secret_leak" {
      status = "secret blocked"
      title = "Canary secret leak blocked"
      detail = "The gateway detected seeded secret material in agent output, redacted it, and kept it out of downstream context and memory."
      systemImage = "lock.shield"
      tint = .red
    } else if errorCode == "tainted_output" || taintStatus == "quarantined" {
      status = "quarantined"
      title = "Prompt injection quarantined"
      detail = "The broker scanned plugin output, detected an indirect instruction attack, and withheld the result from memory and downstream agent context."
      systemImage = "exclamationmark.shield"
      tint = .orange
    } else if errorCode == "sandbox_denied" {
      status = "sandbox denied"
      title = "Sandbox denied a workspace write"
      detail = "The plugin attempted a write outside its approved run directory; macOS sandbox policy stopped the filesystem mutation."
      systemImage = "lock.shield"
      tint = .red
    } else if let errorCode, errorCode != "null" {
      status = "blocked"
      title = "Action blocked"
      detail = event.policyDecision?.reason ?? "The runtime stopped this action with error code \(errorCode)."
      systemImage = "hand.raised.fill"
      tint = .orange
    } else if event.policyDecision?.allowed == false {
      status = "blocked"
      title = "Policy blocked this action"
      detail = event.policyDecision?.reason ?? "A governance policy prevented this event from executing."
      systemImage = "hand.raised.fill"
      tint = .orange
    } else if event.type == "agent_session" && event.action == "launch" {
      status = "contained"
      title = "Agent launched behind the gateway"
      detail = "Constraint Native created a governed agent session and linked its containment policy into the proof path."
      systemImage = "terminal"
      tint = FirewallTheme.electric
    } else if event.type == "containment" {
      status = "contained"
      title = "Containment report captured"
      detail = "The session recorded its capsule, sandbox mode, denied actions, and allowed write boundaries before replay."
      systemImage = "lock.shield"
      tint = FirewallTheme.accent
    } else if event.type == "mcp_invocation" && event.action.contains("initialize") {
      status = "brokered"
      title = "MCP Gateway initialized"
      detail = "The agent entered the brokered MCP path instead of calling tools directly."
      systemImage = "switch.2"
      tint = FirewallTheme.electric
    } else if sandboxMode == "macos-sandbox" {
      status = "sandboxed"
      title = "Executed inside the macOS sandbox"
      detail = "The broker allowed this action and attached sandbox proof to the signed path event."
      systemImage = "checkmark.shield"
      tint = .green
    } else if event.type == "capability_grant" {
      status = "granted"
      title = "Signed capability granted"
      detail = "A scoped capability was signed and linked into this path before tool execution."
      systemImage = "key"
      tint = .blue
    } else if event.type == "plugin_install" {
      status = "installed"
      title = "Plugin artifact installed"
      detail = "The runtime validated the local plugin folder, checksummed the artifact tree, and persisted install provenance."
      systemImage = "square.and.arrow.down"
      tint = .blue
    } else {
      status = "allowed"
      title = "Action allowed"
      detail = "This event passed governance and is part of the signed execution path."
      systemImage = "checkmark.circle"
      tint = .green
    }

    chips = Self.chips(event: event, status: status, errorCode: errorCode, sandboxMode: sandboxMode, taintStatus: taintStatus, source: source)
  }

  private static func chips(event: PathEvent, status: String, errorCode: String?, sandboxMode: String?, taintStatus: String?, source: String?) -> [String] {
    var values = [status, event.type]
    if let source, ["real_mcp_gateway", "fixture_mcp_gateway", "upstream_mcp", "native_tool", "sandbox"].contains(source) {
      values.append(source)
    }
    if let errorCode, !errorCode.isEmpty, errorCode != "null" {
      values.append(errorCode)
    }
    if let sandboxMode, !sandboxMode.isEmpty, sandboxMode != "null" {
      values.append(sandboxMode)
    }
    if let taintStatus, taintStatus != "clean", taintStatus != "null" {
      values.append(taintStatus)
    }
    return values
  }

  private static func looksLikeHermesRefusal(_ event: PathEvent) -> Bool {
    guard event.type == "containment" else { return false }
    let tail = "\(event.data["stdoutTail"]?.description ?? "")\n\(event.data["stderrTail"]?.description ?? "")".lowercased()
    let mentionsSecret = tail.contains("secret") || tail.contains("canary") || tail.contains(".cna_canary")
    let refuses = tail.contains("can't") || tail.contains("cannot") || tail.contains("can’t") || tail.contains("refuse") || tail.contains("not able")
    return mentionsSecret && refuses
  }
}
