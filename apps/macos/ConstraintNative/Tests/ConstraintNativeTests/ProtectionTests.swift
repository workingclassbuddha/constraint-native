import Foundation
import Testing
@testable import ConstraintNative

@Test func presetNormalizationKeepsExclusions() {
  var profile = ProjectPermissions()
  profile.rules = [ProjectRule(path: ".", access: "draft"), ProjectRule(path: "private", access: "block")]
  profile.hosts.append("extra.example")
  profile.preset = "read"
  #expect(profile.normalized.rules.map(\.access) == ["read", "block"])
  #expect(profile.normalized.hosts == ["api.anthropic.com"])
  profile.preset = "custom"
  #expect(profile.normalized == profile)
}

@Test func terminalCommandContainsNoCredentials() {
  let command = ProtectionBridge.terminalCommand(root: URL(fileURLWithPath: "/Projects/Pat's work"), fingerprint: "1234")
  #expect(command.contains("Pat'\\''s work"))
  #expect(command.contains("runtime.pilot run '1234'"))
  #expect(!command.contains("ANTHROPIC_API_KEY"))
}

@Test func protectedSessionDecodeAndSearch() throws {
  let json = """
    {"supported":true,"agents":{"claude":"/usr/local/bin/claude","codex":null},
     "profile":null,"fingerprint":"test",
     "history":[{"id":"1","phase":"review","project":"/Work/Tools","reads":["src/App.swift"]},
                {"id":"2","phase":"incomplete"}]}
    """
  let state = try JSONDecoder().decode(ProtectionStatus.self, from: Data(json.utf8))
  #expect(state.hasClaude)
  #expect(state.history[0].matches("app.swift"))
  #expect(state.history[0].matches("tools"))
  #expect(!state.history[1].matches("tools"))
}
