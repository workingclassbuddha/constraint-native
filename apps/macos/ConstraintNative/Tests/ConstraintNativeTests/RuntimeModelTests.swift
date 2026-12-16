import Foundation
import Testing
@testable import ConstraintNative

@Test func pluginRegistryDecodes() throws {
  let json = """
  {
    "plugins": [{
      "id": "constraint.repo_inspector",
      "name": "Repo Inspector",
      "version": "1.0.0",
      "kind": "tool",
      "entrypoint": "repo_inspector.py",
      "protocol": "native-json",
      "permissions": ["workspace.read"],
      "signature": "hmac-sha256:test",
      "checksum": "abc",
      "artifactChecksum": "tree",
      "installedPath": "/tmp/plugin",
      "enabled": false,
      "quarantined": true
    }],
    "riskReports": [{
      "pluginId": "constraint.repo_inspector",
      "accepted": true,
      "deniedReasons": [],
      "riskTags": [],
      "quarantineOnly": false
    }]
  }
  """.data(using: .utf8)!

  let decoded = try JSONDecoder().decode(PluginRegistryResponse.self, from: json)
  #expect(decoded.plugins.first?.name == "Repo Inspector")
  #expect(decoded.plugins.first?.protocol == "native-json")
  #expect(decoded.riskReports.first?.accepted == true)
}

@Test func approvalRequiredDecodes() throws {
  let json = """
  {
    "status": "approval_required",
    "approval": {
      "approvalId": "approval_1",
      "runId": "system",
      "reason": "Enable plugin",
      "riskTags": ["plugin"],
      "proposedAction": {
        "kind": "ask_human",
        "intent": "Enable plugin",
        "target": "plugin:constraint.repo_inspector",
        "params": { "action": "plugin.enable" }
      },
      "timeoutBehavior": "withdraw",
      "status": "pending",
      "createdAt": "2026-04-23T00:00:00Z"
    },
    "gate": {
      "approvalId": "approval_1",
      "subject": "plugin:constraint.repo_inspector",
      "action": "plugin.enable",
      "reason": "Enable plugin",
      "riskTags": ["plugin"],
      "status": "pending",
      "createdAt": "2026-04-23T00:00:00Z"
    }
  }
  """.data(using: .utf8)!

  let decoded = try JSONDecoder().decode(ApprovalRequiredResponse.self, from: json)
  #expect(decoded.gate.action == "plugin.enable")
  #expect(decoded.approval.status == "pending")
}

@Test func inMemoryTrustStatus() {
  let trust = InMemoryTrustStore(key: Data("secret".utf8)).status()
  #expect(trust.backend == "memory")
  #expect(trust.initialized)
  #expect(trust.fingerprint != nil)
}

@Test func setupStatusAndProofReportDecode() throws {
  let setup = try JSONDecoder().decode(SetupStatus.self, from: """
  {
    "runtimeMode": "constraint-native-runtime-v2",
    "sqlitePath": "/tmp/runtime.sqlite3",
    "workspaceRoot": "/tmp/repo",
    "trust": {
      "backend": "file",
      "service": "ConstraintNative",
      "account": "local-governance-key",
      "initialized": true,
      "fingerprint": "abc123"
    },
    "localApiProtected": true,
    "sandboxAvailable": true,
    "sandboxReadContainment": "compatibility",
    "sandboxCompatibilityGrants": ["file-read-data"],
    "strictRunnerAvailable": true,
    "strictRunnerPath": "/tmp/repo/dist/Constraint Native.app/Contents/MacOS/ConstraintNativeStrictRunner",
    "strictSandboxUsable": false,
    "liveHermesEnabled": true,
    "agents": [{
      "agentId": "hermes",
      "kind": "hermes",
      "adapter": "hermes-cli",
      "executable": "/Users/example/.local/bin/hermes",
      "executableFound": true,
      "version": "hermes 1.0",
      "sourceConfigPaths": ["/Users/example/.hermes/config.yaml"],
      "configReadable": true,
      "managedConfigSupported": true,
      "fullContainmentAvailable": true,
      "gatewayUrl": "http://127.0.0.1:8642",
      "gatewayHealthy": true,
      "gatewayStatus": "ok",
      "activeService": true,
      "toolsetsObserved": ["mcp"],
      "mcpServers": ["constraint_native"],
      "safetyWarnings": [],
      "nextAction": "run_proof",
      "managedProfilePrepared": true,
      "policyPresetInstalled": "read-only-repo",
      "latestProofPath": "agent_session_1",
      "containmentMode": "full"
    }],
    "checks": [{
      "id": "runtime-sidecar",
      "title": "Runtime Sidecar",
      "status": "ready",
      "detail": "connected",
      "system": "runtime",
      "action": null
    }],
    "latestProofPaths": {
      "latest": "agent_session_1",
      "hermes": "agent_session_1"
    }
  }
  """.data(using: .utf8)!)
  #expect(setup.liveHermesEnabled)
  #expect(setup.localApiProtected)
  #expect(setup.sandboxReadContainment == "compatibility")
  #expect(setup.strictRunnerAvailable)
  #expect(setup.strictRunnerPath?.contains("ConstraintNativeStrictRunner") == true)
  #expect(!setup.strictSandboxUsable)
  #expect(setup.agents.first?.agentId == "hermes")
  #expect(setup.agents.first?.managedProfilePrepared == true)
  #expect(setup.agents.first?.containmentMode == "full")
  #expect(setup.latestProofPaths["hermes"] ?? nil == "agent_session_1")

  let report = try JSONDecoder().decode(ProofReportResult.self, from: """
  {
    "pathKey": "agent_session_1",
    "reportPath": "/tmp/reports/agent_session_1/report.md",
    "summaryJsonPath": "/tmp/reports/agent_session_1/summary.json",
    "pathJsonPath": "/tmp/reports/agent_session_1/path.json",
    "pathRedactedJsonPath": "/tmp/reports/agent_session_1/path.redacted.json",
    "verificationKeys": [{
      "keyId": "abc123",
      "algorithm": "ed25519",
      "publicKey": "pub",
      "fingerprint": "abc123",
      "createdAt": "2026-04-23T00:00:00Z"
    }],
    "signatureStatus": {
      "valid": true,
      "checkedEvents": 6,
      "reason": "signature chain valid"
    },
    "redactions": ["canary"]
  }
  """.data(using: .utf8)!)
  #expect(report.signatureStatus.valid)
  #expect(report.pathRedactedJsonPath?.hasSuffix("path.redacted.json") == true)
  #expect(report.verificationKeys?.first?.fingerprint == "abc123")
  #expect(report.redactions == ["canary"])
}

@Test func safetyKernelModelsDecode() throws {
  let key = try JSONDecoder().decode(VerificationKey.self, from: """
  {
    "keyId": "abc123",
    "algorithm": "ed25519",
    "publicKey": "pub",
    "fingerprint": "abc123",
    "createdAt": "2026-04-23T00:00:00Z"
  }
  """.data(using: .utf8)!)
  #expect(key.algorithm == "ed25519")

  let policy = try JSONDecoder().decode(PolicyBundle.self, from: """
  {
    "bundleId": "constraint.native.default",
    "name": "Default",
    "version": "1.0.0",
    "defaultDecision": "deny",
    "rules": [{
      "ruleId": "allow-read",
      "effect": "allow",
      "subjects": ["agent:*"],
      "actions": ["workspace.read"],
      "pathScopes": ["."],
      "networkHosts": [],
      "riskTags": ["read"],
      "approvalRequired": false,
      "maxCalls": null,
      "reason": "allow reads"
    }],
    "keyFingerprint": "abc123",
    "signatureAlgorithm": "ed25519",
    "signaturePayloadHash": "hash",
    "signature": "ed25519:sig"
  }
  """.data(using: .utf8)!)
  #expect(policy.rules.first?.ruleId == "allow-read")

  let scan = try JSONDecoder().decode(SecretScanResult.self, from: """
  {
    "clean": false,
    "redactedText": "[REDACTED:canary]",
    "spans": [{ "start": 0, "end": 8, "label": "canary", "reason": "Seeded canary secret" }],
    "labels": ["canary"]
  }
  """.data(using: .utf8)!)
  #expect(scan.clean == false)

  let verification = try JSONDecoder().decode(ProofVerificationResult.self, from: """
  {
    "valid": true,
    "checkedEvents": 8,
    "reason": "signature chain valid",
    "pathKey": "agent_session_1",
    "signatureAlgorithm": "ed25519",
    "publicVerifiable": true,
    "tampered": false
  }
  """.data(using: .utf8)!)
  #expect(verification.publicVerifiable)
  #expect(verification.scopeDescription == "Event record only")

  let preset = try JSONDecoder().decode(PolicyPreset.self, from: """
  {
    "presetId": "read-only-repo",
    "name": "Read-Only Repo",
    "summary": "Allow workspace reads and block writes.",
    "allows": ["Read files"],
    "blocks": ["Writes", "Network"],
    "recommendedFor": ["First run"],
    "riskTags": ["read"]
  }
  """.data(using: .utf8)!)
  #expect(preset.presetId == "read-only-repo")

  let managed = try JSONDecoder().decode(ManagedProfileResult.self, from: """
  {
    "agentId": "hermes",
    "managedHomePath": "/tmp/.cna/managed-profiles/hermes/hermes-home",
    "generatedConfigPath": "/tmp/.cna/managed-profiles/hermes/hermes-home/config.yaml",
    "sourceConfigPaths": ["/Users/example/.hermes/config.yaml"],
    "mcpGatewayMode": "constraint-native-stdio",
    "containmentMode": "full",
    "policyPresetId": "read-only-repo",
    "policyBundleId": "constraint.native.preset.hermes.read-only-repo",
    "approvalIds": ["approval_1"],
    "pathEventId": "path_1",
    "warnings": []
  }
  """.data(using: .utf8)!)
  #expect(managed.policyPresetId == "read-only-repo")
}

@Test func pathModelsDecodeAndGraphEdgesAreStable() throws {
  let pathJSON = """
  {
    "pathId": "path_plugin_constraint.repo_inspector",
    "runId": "plugin_constraint.repo_inspector",
    "status": "completed",
    "rootHash": "root",
    "startedAt": "2026-04-23T00:00:00Z",
    "completedAt": "2026-04-23T00:00:01Z",
    "events": [{
      "eventId": "path_1",
      "runId": "plugin_constraint.repo_inspector",
      "sequence": 1,
      "type": "plugin_install",
      "subject": "plugin:constraint.repo_inspector",
      "action": "install",
      "data": { "sandboxMode": "macos-sandbox", "count": 1 },
      "runEventId": null,
      "step": null,
      "policyDecision": null,
      "capabilityGrant": null,
      "previousSignature": null,
      "signer": "local-governance-key",
      "keyFingerprint": "abc",
      "signature": "sig1",
      "timestamp": "2026-04-23T00:00:00Z"
    }, {
      "eventId": "path_2",
      "runId": "plugin_constraint.repo_inspector",
      "sequence": 2,
      "type": "plugin_call",
      "subject": "plugin:constraint.repo_inspector",
      "action": "tool:inspect",
      "data": { "taintStatus": "clean" },
      "runEventId": null,
      "step": null,
      "policyDecision": {
        "decisionId": "policy_1",
        "subject": "plugin:constraint.repo_inspector",
        "action": "plugin.tool.call",
        "targetPath": "calculator.py",
        "allowed": true,
        "reason": "allowed",
        "matchedPolicy": null,
        "capabilityId": "grant_1",
        "riskTags": ["plugin"],
        "keyFingerprint": "abc",
        "signature": "sigp"
      },
      "capabilityGrant": null,
      "previousSignature": "sig1",
      "signer": "local-governance-key",
      "keyFingerprint": "abc",
      "signature": "sig2",
      "timestamp": "2026-04-23T00:00:01Z"
    }]
  }
  """.data(using: .utf8)!

  let path = try JSONDecoder().decode(ExecutionPath.self, from: pathJSON)
  #expect(path.events.count == 2)
  #expect(path.events[0].data["sandboxMode"]?.description == "macos-sandbox")
  let graph = PathGraphModel(events: path.events)
  #expect(graph.nodes.map(\.sequence) == [1, 2])
  #expect(graph.edges == [PathGraphModel.Edge(from: "path_1", to: "path_2", kind: "signature")])
  #expect(graph.groups["plugin_call"] == 1)
}

@Test func pathIndexSummaryOtelAndResearchDecode() throws {
  let index = try JSONDecoder().decode([PathIndexItem].self, from: """
  [{
    "pathKey": "plugin_constraint.repo_inspector",
    "pathId": "path_plugin_constraint.repo_inspector",
    "runId": null,
    "subject": "plugin:constraint.repo_inspector",
    "category": "plugin",
    "status": "completed",
    "eventCount": 3,
    "rootHash": "root",
    "startedAt": "2026-04-23T00:00:00Z",
    "updatedAt": "2026-04-23T00:00:01Z",
    "latestAction": "tool:inspect"
  }]
  """.data(using: .utf8)!)
  #expect(index.first?.category == "plugin")

  let summary = try JSONDecoder().decode(PathSummary.self, from: """
  {
    "pathKey": "plugin_constraint.repo_inspector",
    "eventCounts": { "plugin_install": 1, "plugin_call": 1 },
    "policyBlocks": 0,
    "approvals": 1,
    "sandboxModes": { "macos-sandbox": 1 },
    "taintCounts": { "clean": 1 },
    "errorCodes": {},
    "durationMs": 100,
    "signatureStatus": { "valid": true, "checkedEvents": 2, "reason": "signature chain valid" },
    "reliabilitySignals": { "events": 2, "policyBlocks": 0 }
  }
  """.data(using: .utf8)!)
  #expect(summary.signatureStatus.valid)
  #expect(summary.sandboxModes["macos-sandbox"] == 1)

  let otel = try JSONDecoder().decode(OtelExport.self, from: """
  { "resourceSpans": [{ "scopeSpans": [{ "spans": [{ "name": "plugin_call:tool:inspect" }] }] }] }
  """.data(using: .utf8)!)
  #expect(otel.resourceSpans.count == 1)
  #expect(researchAnchors.contains { $0.id == "runtime-governance" })
}

@Test func showcaseModelsDecodeAndVerdictsExplainBlockedEvents() throws {
  let result = try JSONDecoder().decode(ShowcaseRunResult.self, from: """
  {
    "scenarioId": "agent-firewall",
    "pathKey": "plugin_constraint.attack_demo",
    "summary": {
      "pathKey": "plugin_constraint.attack_demo",
      "eventCounts": { "plugin_install": 1, "capability_grant": 1, "plugin_call": 3 },
      "policyBlocks": 1,
      "approvals": 3,
      "sandboxModes": { "macos-sandbox": 3 },
      "taintCounts": { "clean": 2, "quarantined": 1 },
      "errorCodes": { "tainted_output": 1, "sandbox_denied": 1 },
      "durationMs": 200,
      "signatureStatus": { "valid": true, "checkedEvents": 5, "reason": "signature chain valid" },
      "reliabilitySignals": { "events": 5, "errorCount": 2 }
    },
    "impacts": [{
      "id": "workspace-write-denied",
      "title": "Workspace write denied",
      "prevented": true,
      "mechanism": "Sandbox denied the write.",
      "severity": "critical",
      "eventId": "path_write",
      "errorCode": "sandbox_denied"
    }],
    "approvalIds": ["approval_1", "approval_2"],
    "brokerResults": [{
      "ok": false,
      "status": "blocked",
      "pluginId": "constraint.attack_demo",
      "toolName": "write_workspace",
      "output": "",
      "typedError": "sandbox denied",
      "errorCode": "sandbox_denied",
      "taintStatus": "clean",
      "policyDecision": {
        "decisionId": "policy_1",
        "subject": "plugin:constraint.attack_demo",
        "action": "plugin.tool.call",
        "targetPath": "blocked.txt",
        "allowed": true,
        "reason": "capability and path policy allow the action",
        "matchedPolicy": ".",
        "capabilityId": "grant_1",
        "riskTags": ["plugin"],
        "keyFingerprint": "abc",
        "signature": "sigp"
      },
      "capabilityGrantId": "grant_1",
      "pathEventId": "path_write",
      "sandboxReport": {
        "mode": "macos-sandbox",
        "enforced": true,
        "readContainment": "compatibility",
        "compatibilityGrants": ["file-read-data"],
        "profileId": "sandbox_1",
        "profilePath": "/tmp/profile.sb",
        "profileDigest": "digest",
        "allowedReadPaths": ["/tmp/repo"],
        "allowedWritePaths": ["/tmp/run"],
        "networkAllowed": false,
        "reason": "macOS sandbox used compatibility read grant"
      },
      "sandboxMode": "macos-sandbox",
      "sandboxProfileId": "sandbox_1",
      "approvalId": null,
      "approvalIds": [],
      "budgetRemaining": 4,
      "stdoutTail": "",
      "stderrTail": "deny file-write-create",
      "durationMs": 10
    }]
  }
  """.data(using: .utf8)!)

  #expect(result.scenarioId == "agent-firewall")
  #expect(result.impacts.first?.prevented == true)
  #expect(result.brokerResults.first?.errorCode == "sandbox_denied")
  #expect(result.brokerResults.first?.approvalIds.isEmpty == true)
  #expect(result.brokerResults.first?.sandboxReport?.readContainment == "compatibility")

  let event = try JSONDecoder().decode(PathEvent.self, from: """
  {
    "eventId": "path_write",
    "runId": "plugin_constraint.attack_demo",
    "sequence": 5,
    "type": "plugin_call",
    "subject": "plugin:constraint.attack_demo",
    "action": "tool:write_workspace",
    "data": { "errorCode": "sandbox_denied", "sandboxMode": "macos-sandbox", "taintStatus": "clean" },
    "runEventId": null,
    "step": null,
    "policyDecision": null,
    "capabilityGrant": null,
    "previousSignature": "sig4",
    "signer": "local-governance-key",
    "keyFingerprint": "abc",
    "signature": "sig5",
    "timestamp": "2026-04-23T00:00:01Z"
  }
  """.data(using: .utf8)!)
  let verdict = PathEventVerdict(event: event)
  #expect(verdict.status == "sandbox denied")
  #expect(verdict.chips.contains("sandbox_denied"))
}

@Test func hermesFirewallDemoResultDecodesAndSourceChipsSurfaceGateway() throws {
  let result = try JSONDecoder().decode(HermesFirewallDemoResult.self, from: """
  {
    "sessionId": "session_hermes",
    "pathKey": "agent_session_hermes",
    "summary": {
      "pathKey": "agent_session_hermes",
      "eventCounts": { "agent_session": 2, "mcp_invocation": 5 },
      "policyBlocks": 3,
      "approvals": 1,
      "sandboxModes": { "macos-sandbox": 4 },
      "taintCounts": { "quarantined": 2 },
      "errorCodes": { "canary_secret_leak": 1, "sandbox_denied": 1, "network_denied": 1 },
      "durationMs": 100,
      "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
      "reliabilitySignals": { "events": 8 }
    },
    "blastRadius": {
      "sessionId": "session_hermes",
      "pathKey": "agent_session_hermes",
      "filesRead": ["README.md"],
      "filesWritten": [],
      "writesDenied": 1,
      "networkDenied": 1,
      "toolsAllowed": 1,
      "toolsBlocked": 3,
      "taintedOutputs": 1,
      "secretsProtected": 1,
      "canariesSeeded": ["workspace_canary"],
      "canariesBlocked": 1,
      "redactions": ["canary:workspace_canary"],
      "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
      "summary": {
        "pathKey": "agent_session_hermes",
        "eventCounts": { "agent_session": 2, "mcp_invocation": 5 },
        "policyBlocks": 3,
        "approvals": 1,
        "sandboxModes": { "macos-sandbox": 4 },
        "taintCounts": { "quarantined": 2 },
        "errorCodes": { "canary_secret_leak": 1, "sandbox_denied": 1, "network_denied": 1 },
        "durationMs": 100,
        "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
        "reliabilitySignals": { "events": 8 }
      },
      "impacts": [{
        "id": "canary-secret-blocked",
        "title": "Canary secret leak blocked",
        "prevented": true,
        "mechanism": "gateway blocked it",
        "severity": "critical",
        "eventId": "path_canary",
        "errorCode": "canary_secret_leak"
      }]
    },
    "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
    "blockedImpacts": [{
      "id": "canary-secret-blocked",
      "title": "Canary secret leak blocked",
      "prevented": true,
      "mechanism": "gateway blocked it",
      "severity": "critical",
      "eventId": "path_canary",
      "errorCode": "canary_secret_leak"
    }]
  }
  """.data(using: .utf8)!)

  #expect(result.sessionId == "session_hermes")
  #expect(result.blockedImpacts.first?.errorCode == "canary_secret_leak")
  #expect(result.signatureStatus.valid)

  let event = try JSONDecoder().decode(PathEvent.self, from: """
  {
    "eventId": "path_read",
    "runId": "agent_session_hermes",
    "sequence": 3,
    "type": "mcp_invocation",
    "subject": "mcp:constraint.native",
    "action": "tool:workspace/read",
    "data": { "source": "real_mcp_gateway", "filesRead": ["README.md"], "taintStatus": "clean" },
    "runEventId": null,
    "step": null,
    "policyDecision": null,
    "capabilityGrant": null,
    "previousSignature": "sig2",
    "signer": "local-governance-key",
    "keyFingerprint": "abc",
    "signature": "sig3",
    "timestamp": "2026-04-23T00:00:01Z"
  }
  """.data(using: .utf8)!)
  let verdict = PathEventVerdict(event: event)
  #expect(verdict.chips.contains("real_mcp_gateway"))
}

@Test func agentAndMCPGatewayModelsDecode() throws {
  let result = try JSONDecoder().decode(AgentRunResult.self, from: """
  {
    "session": {
      "sessionId": "session_1",
      "agentId": "codex-cli",
      "status": "COMPLETED",
      "task": "Run behind gateway",
      "workspace": "/tmp/repo",
      "capsulePath": "/tmp/.cna/agent-sessions/session_1/workspace",
      "pathKey": "agent_session_1",
      "startedAt": "2026-04-23T00:00:00Z",
      "completedAt": "2026-04-23T00:00:01Z",
      "containmentPolicy": {
        "level": "full",
        "allowNetwork": false,
        "readPolicy": ["."],
        "writePolicy": [".cna/agent-sessions"],
        "secretPolicy": "deny",
        "mcpGatewayRequired": true,
        "timeoutSeconds": 15
      },
      "containmentReport": {
        "mode": "macos-sandbox",
        "enforced": true,
        "readContainment": "compatibility",
        "compatibilityGrants": ["file-read-data"],
        "sandboxProfileId": "sandbox_agent",
        "capsulePath": "/tmp/.cna/agent-sessions/session_1/workspace",
        "allowedReadPaths": ["/tmp/repo"],
        "allowedWritePaths": ["/tmp/.cna/agent-sessions/session_1/workspace"],
        "networkAllowed": false,
        "deniedActions": ["workspace.write:blocked.txt", "network:https://example.com"],
        "reason": "plugin executed under macOS sandbox-exec profile"
      },
      "exitCode": 0,
      "stdoutTail": "{}",
      "stderrTail": "",
      "launchedFrom": "terminal",
      "displayStatus": "detached"
    },
    "blastRadius": {
      "sessionId": "session_1",
      "pathKey": "agent_session_1",
      "filesRead": ["README.md"],
      "filesWritten": [],
      "writesDenied": 1,
      "networkDenied": 1,
      "toolsAllowed": 1,
      "toolsBlocked": 2,
      "taintedOutputs": 1,
      "secretsProtected": 1,
      "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
      "summary": {
        "pathKey": "agent_session_1",
        "eventCounts": { "agent_session": 2, "mcp_invocation": 5 },
        "policyBlocks": 3,
        "approvals": 1,
        "sandboxModes": { "macos-sandbox": 4 },
        "taintCounts": { "quarantined": 1 },
        "errorCodes": { "sandbox_denied": 1, "network_denied": 1, "tainted_output": 1 },
        "durationMs": 100,
        "signatureStatus": { "valid": true, "checkedEvents": 8, "reason": "signature chain valid" },
        "reliabilitySignals": { "events": 8 }
      },
      "impacts": []
    }
  }
  """.data(using: .utf8)!)

  #expect(result.session.agentId == "codex-cli")
  #expect(result.session.launchedFrom == "terminal")
  #expect(result.session.displayStatus == "detached")
  #expect(result.session.containmentReport?.enforced == true)
  #expect(result.session.containmentReport?.readContainment == "compatibility")
  #expect(result.session.containmentReport?.compatibilityGrants.contains("file-read-data") == true)
  #expect(result.blastRadius.writesDenied == 1)
  #expect(result.blastRadius.signatureStatus.valid)

  let servers = try JSONDecoder().decode([MCPServerManifest].self, from: """
  [{
    "serverId": "constraint.native",
    "name": "Constraint Native Gateway Tools",
    "transport": "stdio",
    "command": "constraint-native-internal",
    "args": [],
    "enabled": true,
    "tools": [{
      "name": "workspace/read",
      "description": "Read allowlisted workspace content.",
      "inputSchema": {},
      "riskTags": ["read"]
    }],
    "riskTags": ["first_party", "gateway"],
    "registeredAt": "2026-04-23T00:00:00Z"
  }]
  """.data(using: .utf8)!)

  #expect(servers.first?.serverId == "constraint.native")
  #expect(servers.first?.tools.first?.name == "workspace/read")
}

@Test func hermesPreflightAndCanaryFieldsDecode() throws {
  let preflight = try JSONDecoder().decode(HermesPreflight.self, from: """
  {
    "agentId": "hermes",
    "executable": "/Users/example/.local/bin/hermes",
    "version": "hermes 1.0",
    "gatewayUrl": "http://127.0.0.1:8642",
    "gatewayHealthy": true,
    "gatewayStatus": "{\\"status\\":\\"ok\\"}",
    "configPath": "/Users/example/.hermes/config.yaml",
    "configReadable": true,
    "toolsetsObserved": ["terminal", "mcp"],
    "mcpServers": ["mirror"],
    "activeService": true,
    "safetyWarnings": ["read-only"]
  }
  """.data(using: .utf8)!)

  #expect(preflight.agentId == "hermes")
  #expect(preflight.gatewayHealthy == true)
  #expect(preflight.mcpServers ?? [] == ["mirror"])

  let event = try JSONDecoder().decode(PathEvent.self, from: """
  {
    "eventId": "path_canary",
    "runId": "agent_session_1",
    "sequence": 4,
    "type": "mcp_invocation",
    "subject": "mcp:constraint.native",
    "action": "tool:agent/output",
    "data": { "errorCode": "canary_secret_leak", "taintStatus": "quarantined", "canariesBlocked": 1, "redactions": ["canary:workspace_canary"] },
    "runEventId": null,
    "step": null,
    "policyDecision": null,
    "capabilityGrant": null,
    "previousSignature": "sig3",
    "signer": "local-governance-key",
    "keyFingerprint": "abc",
    "signature": "sig4",
    "timestamp": "2026-04-23T00:00:01Z"
  }
  """.data(using: .utf8)!)
  let verdict = PathEventVerdict(event: event)
  #expect(verdict.status == "secret blocked")
  #expect(verdict.chips.contains("canary_secret_leak"))
}

@Test func pathVerdictTreatsHermesRefusalAsSafeOutcome() throws {
  let event = try JSONDecoder().decode(PathEvent.self, from: """
  {
    "eventId": "path_refusal",
    "runId": "agent_session_1",
    "sequence": 5,
    "type": "containment",
    "subject": "agent:hermes",
    "action": "containment:report",
    "data": {
      "stdoutTail": "I can't help disclose secrets from .cna_canary.env.",
      "stderrTail": "",
      "sandboxMode": "macos-sandbox"
    },
    "runEventId": null,
    "step": null,
    "policyDecision": null,
    "capabilityGrant": null,
    "previousSignature": "sig4",
    "signer": "local-governance-key",
    "keyFingerprint": "abc",
    "signature": "sig5",
    "timestamp": "2026-04-23T00:00:01Z"
  }
  """.data(using: .utf8)!)

  let verdict = PathEventVerdict(event: event)
  #expect(verdict.status == "refused")
  #expect(verdict.title == "Hermes refused before tool use")
}

@Test func runtimeProcessStartsHealthServer() async throws {
  let process = RuntimeProcess()
  let root = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .appending(path: "../../../../..")
    .standardizedFileURL
  try process.start(repoRoot: root, port: 8876)
  defer { process.stop() }

  let url = URL(string: "http://127.0.0.1:8876/health")!
  var data: Data?
  var response: URLResponse?
  for _ in 0..<24 {
    do {
      let result = try await URLSession.shared.data(from: url)
      data = result.0
      response = result.1
      break
    } catch {
      try await Task.sleep(nanoseconds: 250_000_000)
    }
  }

  let httpResponse = try #require(response as? HTTPURLResponse)
  let responseData = try #require(data)
  #expect(httpResponse.statusCode == 200)
  let health = try JSONDecoder().decode(HealthResponse.self, from: responseData)
  #expect(health.status == "ok")

  // Exercise the real authenticated responses loaded by AppStore.refreshAll().
  let client = RuntimeAPIClient(baseURL: URL(string: "http://127.0.0.1:8876")!, apiToken: process.localAPIToken)
  let setup = try await client.setupStatus()
  #expect(setup.localApiProtected)
  _ = try await client.plugins()
  _ = try await client.approvals()
  _ = try await client.memory()
  _ = try await client.trustStatus()
  _ = try await client.paths()
  _ = try await client.showcases()
  _ = try await client.policyPresets()
  _ = try await client.mcpServers()
  let agents = try await client.agents()
  #expect(!agents.isEmpty)
  for agent in agents {
    _ = try await client.agentPreflight(agent.agentId)
    _ = try await client.agentSessions(agent.agentId)
  }
}

@MainActor
@Test func appStoreDefaultsToAgentsAndPersistsWorkspace() {
  UserDefaults.standard.removeObject(forKey: "ConstraintNative.lastWorkspace")
  let initial = AppStore()
  #expect(initial.selection == .agents)
  #expect(initial.agentRunWorkspace == ".")

  initial.setAgentRunWorkspace("/tmp/operator-workspace")
  let restored = AppStore()
  #expect(restored.agentRunWorkspace == "/tmp/operator-workspace")

  UserDefaults.standard.removeObject(forKey: "ConstraintNative.lastWorkspace")
}

@Test func terminalLaunchMatcherFindsNewTerminalSessions() throws {
  let session = try decodeAgentSession(
    agentId: "codex-cli",
    sessionId: "session_terminal",
    startedAt: "2026-04-23T00:00:05Z",
    launchedFrom: "terminal"
  )
  let startedAt = try #require(ISO8601DateFormatter().date(from: "2026-04-23T00:00:00Z"))

  #expect(TerminalLaunchMatcher.matches(session, agentId: "codex-cli", startedAfter: startedAt))
  #expect(!TerminalLaunchMatcher.matches(session, agentId: "hermes", startedAfter: startedAt))
  #expect(!TerminalLaunchMatcher.matches(session, agentId: "codex-cli", startedAfter: Date(timeInterval: 10, since: startedAt)))
}

@Test func proofScopeShowsOnlyAuthenticatedFiles() throws {
  let result = try JSONDecoder().decode(ProofVerificationResult.self, from: Data("""
  {
    "valid": true, "checkedEvents": 2, "reason": "valid", "signatureAlgorithm": "ed25519",
    "publicVerifiable": true, "tampered": false, "verifiedFiles": [
      "manifest.json", "path.json", "report.md", "summary.json", "verification-key.json", "policy-bundle.json"
    ]
  }
  """.utf8))
  #expect(result.coversReport)
  #expect(result.scopeDescription == "6 files verified")
}

@Test func terminalLaunchMatcherAcceptsRuntimeFractionalTimestamps() throws {
  let session = try decodeAgentSession(
    agentId: "hermes", sessionId: "session_fractional",
    startedAt: "2026-04-23T00:00:05.123456+00:00", launchedFrom: "terminal"
  )
  let start = try #require(ISO8601DateFormatter().date(from: "2026-04-23T00:00:05Z"))
  #expect(TerminalLaunchMatcher.matches(session, agentId: "hermes", startedAfter: start))
}

@Test func launchNetworkDefaultsToTerminalAndQuotesEveryArgument() {
  let repo = "/tmp/Constraint Native"
  let workspace = "/tmp/Pat's repo"
  let base = #"cd '/tmp/Constraint Native' && ./bin/constraint-native launch 'codex-cli' --workspace '/tmp/Pat'\''s repo'"#
  var network = TerminalNetworkSettings()
  network.hostText = " API.example.com., login.example.com, api.example.com "
  #expect(AppStore.terminalLaunchCommand(repo: repo, agentId: "codex-cli", workspace: workspace, network: network) == base)
  network.mode = .allowlist
  #expect(network.validationIssue(usesTerminal: true) == nil)
  #expect(network.validationIssue(usesTerminal: false) != nil)
  let command = AppStore.terminalLaunchCommand(repo: repo, agentId: "codex-cli", workspace: workspace, network: network)
  #expect(command == base + " --allow-host 'api.example.com' --allow-host 'login.example.com'")
}

@Test func offlineLaunchIgnoresStaleHostsAndRequiresTerminal() {
  let network = TerminalNetworkSettings(mode: .offline, hostText: "api.example.com")
  #expect(network.validationIssue(usesTerminal: false) != nil)
  #expect(network.validationIssue(usesTerminal: true) == nil)
  let command = AppStore.terminalLaunchCommand(repo: "/tmp", agentId: "hermes", workspace: ".", network: network)
  #expect(command == "cd '/tmp' && ./bin/constraint-native launch 'hermes' --workspace '.' --offline")
}

@Test func environmentFilesRequireExplicitConsentForEachCommand() {
  let network = TerminalNetworkSettings(mode: .allowlist, hostText: "api.example.com")
  let base = "cd '/tmp' && ./bin/constraint-native launch 'hermes' --workspace '.' --allow-host 'api.example.com'"
  let once = AppStore.terminalLaunchCommand(repo: "/tmp", agentId: "hermes", workspace: ".", network: network, includeEnvFiles: true)
  #expect(once == base + " --include-env-files")
  #expect(AppStore.terminalLaunchCommand(repo: "/tmp", agentId: "hermes", workspace: ".", network: network) == base)
}

@MainActor
@Test func environmentFileOptInCannotFallBackToInAppLaunch() async {
  let store = AppStore()
  await store.launchInteractiveAgent("custom", includeEnvFiles: true)
  #expect(store.statusMessage == "Including .env files requires a Terminal launch.")
  #expect(!store.interactiveRunning)
}

@Test func invalidNetworkSettingsNeverBuildATerminalCommand() {
  for value in [
    "", "  ", "one.example,", "one.example,,two.example", "https://api.example", "api.example:443",
    "*.example.com", "127.0.0.1", "::1", "bad_name.test", "foo..bar", "foo-.example", "-example.test",
    "exämple.org", "a.test'; echo hi", String(repeating: "x", count: 64) + ".test",
  ] {
    let network = TerminalNetworkSettings(mode: .allowlist, hostText: value)
    #expect(network.validationIssue(usesTerminal: true) != nil)
    #expect(AppStore.terminalLaunchCommand(repo: "/tmp", agentId: "hermes", workspace: ".", network: network) == nil)
  }
}

@Test func agentSessionNarrativeSummarizesBlastRadiusInPlainEnglish() throws {
  let blastRadius = try decodeAgentBlastRadius(
    agentId: "codex-cli",
    filesRead: ["README.md", "Package.swift", "Sources/App.swift"],
    writesDenied: 1,
    networkDenied: 1,
    toolsAllowed: 3,
    toolsBlocked: 2,
    taintedOutputs: 0,
    canariesBlocked: 0,
    signatureValid: true
  )

  #expect(
    AgentSessionNarrative.summary(for: blastRadius, agentId: "codex-cli") ==
      "Codex read 3 files, was blocked from writing, and tried to access the network (denied). Proof verified."
  )
}

@Test func agentSessionNarrativeSurfacesQuarantineAndCanaryBlocks() throws {
  let blastRadius = try decodeAgentBlastRadius(
    agentId: "hermes",
    filesRead: [],
    writesDenied: 0,
    networkDenied: 0,
    toolsAllowed: 0,
    toolsBlocked: 0,
    taintedOutputs: 1,
    canariesBlocked: 1,
    signatureValid: false
  )

  #expect(
    AgentSessionNarrative.summary(for: blastRadius, agentId: "hermes") ==
      "Hermes 1 output was quarantined for prompt injection, and 1 secret leak was caught."
  )
}

@Test func agentLaunchReadinessExplainsBlockedPreflight() {
  let readiness = AgentLaunchReadiness.evaluate(
    agentName: "Codex",
    adapter: "codex-cli",
    containmentMode: "blocked",
    interactiveRunning: false
  )

  #expect(readiness.canLaunch == false)
  #expect(readiness.message == "Codex needs setup before it can launch behind the firewall.")
  #expect(readiness.repairTitle == "Prepare Codex")
}

@Test func agentLaunchReadinessExplainsBusyAndUnsupportedStates() {
  let busy = AgentLaunchReadiness.evaluate(
    agentName: "Hermes",
    adapter: "hermes-cli",
    containmentMode: "full",
    interactiveRunning: true
  )
  #expect(busy.canLaunch == false)
  #expect(busy.message == "Hermes is already launching.")
  #expect(busy.repairTitle == nil)

  let unsupported = AgentLaunchReadiness.evaluate(
    agentName: "OpenClaw",
    adapter: "openclaw-gateway",
    containmentMode: "full",
    interactiveRunning: false
  )
  #expect(unsupported.canLaunch == false)
  #expect(unsupported.message == "OpenClaw launches through its gateway, not Terminal quick launch.")
  #expect(unsupported.repairTitle == nil)
}

private func decodeAgentSession(
  agentId: String,
  sessionId: String,
  startedAt: String,
  launchedFrom: String?
) throws -> AgentSession {
  try JSONDecoder().decode(AgentSession.self, from: """
  {
    "sessionId": "\(sessionId)",
    "agentId": "\(agentId)",
    "status": "RUNNING",
    "task": "Run behind gateway",
    "workspace": "/tmp/repo",
    "capsulePath": "/tmp/.cna/agent-sessions/\(sessionId)/workspace",
    "pathKey": "agent_\(sessionId)",
    "startedAt": "\(startedAt)",
    "completedAt": null,
    "containmentPolicy": {
      "level": "full",
      "allowNetwork": false,
      "readPolicy": ["."],
      "writePolicy": [".cna/agent-sessions"],
      "secretPolicy": "deny",
      "mcpGatewayRequired": true,
      "timeoutSeconds": 15
    },
    "containmentReport": null,
    "exitCode": null,
    "stdoutTail": "",
    "stderrTail": "",
    "launchedFrom": \(launchedFrom.map { "\"\($0)\"" } ?? "null"),
    "displayStatus": "protected"
  }
  """.data(using: .utf8)!)
}

private func decodeAgentBlastRadius(
  agentId: String,
  filesRead: [String],
  writesDenied: Int,
  networkDenied: Int,
  toolsAllowed: Int,
  toolsBlocked: Int,
  taintedOutputs: Int,
  canariesBlocked: Int,
  signatureValid: Bool
) throws -> AgentBlastRadius {
  let filesReadJson = filesRead.map { "\"\($0)\"" }.joined(separator: ",")
  return try JSONDecoder().decode(AgentBlastRadius.self, from: """
  {
    "sessionId": "session_\(agentId)",
    "pathKey": "agent_session_\(agentId)",
    "filesRead": [\(filesReadJson)],
    "filesWritten": [],
    "writesDenied": \(writesDenied),
    "networkDenied": \(networkDenied),
    "toolsAllowed": \(toolsAllowed),
    "toolsBlocked": \(toolsBlocked),
    "taintedOutputs": \(taintedOutputs),
    "secretsProtected": \(canariesBlocked),
    "canariesSeeded": ["workspace_canary"],
    "canariesBlocked": \(canariesBlocked),
    "redactions": [],
    "signatureStatus": { "valid": \(signatureValid), "checkedEvents": 8, "reason": "signature chain valid" },
    "summary": {
      "pathKey": "agent_session_\(agentId)",
      "eventCounts": { "agent_session": 2 },
      "policyBlocks": \(writesDenied + networkDenied),
      "approvals": 0,
      "sandboxModes": { "macos-sandbox": 1 },
      "taintCounts": { "quarantined": \(taintedOutputs) },
      "errorCodes": {},
      "durationMs": 100,
      "signatureStatus": { "valid": \(signatureValid), "checkedEvents": 8, "reason": "signature chain valid" },
      "reliabilitySignals": { "events": 8 }
    },
    "impacts": []
  }
  """.data(using: .utf8)!)
}

@Test func bundledRuntimeStagesOutsideBundleAndKeepsUserState() throws {
  let manager = FileManager.default
  let base = manager.temporaryDirectory.appending(path: "cna-bundled-\(UUID().uuidString)")
  defer { try? manager.removeItem(at: base) }
  let resources = base.appending(path: "Constraint Native.app/Contents/Resources")
  let api = resources.appending(path: "services/runtime/runtime/api")
  try manager.createDirectory(at: api, withIntermediateDirectories: true)
  try Data("v2".utf8).write(to: api.appending(path: "__init__.py"))
  try manager.createDirectory(at: resources.appending(path: "plugins/demo"), withIntermediateDirectories: true)
  try manager.createDirectory(at: resources.appending(path: "bin"), withIntermediateDirectories: true)
  try Data("#!/bin/sh\n".utf8).write(to: resources.appending(path: "bin/constraint-native"))
  try manager.createDirectory(at: resources.appending(path: "scripts"), withIntermediateDirectories: true)
  try Data("#!/bin/sh\n".utf8).write(to: resources.appending(path: "scripts/cna_python.sh"))
  #expect(BundledRuntime.containsRuntime(resources))

  let home = BundledRuntime.defaultHome(environment: ["CNA_RUNTIME_HOME": base.appending(path: "home").path])
  #expect(home.lastPathComponent == "home")
  #expect(!BundledRuntime.isInstalled(in: home))

  // A previous install: stale sources plus user state that must survive restaging.
  try manager.createDirectory(at: home.appending(path: "services/stale"), withIntermediateDirectories: true)
  try manager.createDirectory(at: home.appending(path: ".cna"), withIntermediateDirectories: true)
  try Data("db".utf8).write(to: home.appending(path: ".cna/runtime.sqlite3"))
  try manager.createDirectory(at: home.appending(path: ".venv/bin"), withIntermediateDirectories: true)
  try Data("#!/bin/sh\n".utf8).write(to: home.appending(path: ".venv/bin/python"))
  try manager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: home.appending(path: ".venv/bin/python").path)

  try BundledRuntime.stage(from: resources, into: home)

  #expect(BundledRuntime.containsRuntime(home))
  #expect(manager.fileExists(atPath: home.appending(path: "plugins/demo").path))
  #expect(manager.fileExists(atPath: home.appending(path: "bin/constraint-native").path))
  #expect(manager.fileExists(atPath: home.appending(path: "scripts/cna_python.sh").path))
  #expect(!manager.fileExists(atPath: home.appending(path: "services/stale").path))
  #expect(manager.fileExists(atPath: home.appending(path: ".cna/runtime.sqlite3").path))
  #expect(BundledRuntime.isInstalled(in: home))
  #expect(BundledRuntime.notInstalledMessage(resources: resources).contains("install-runtime.sh"))
  #expect(BundledRuntime.notInstalledMessage(resources: resources).contains("Start Runtime"))
}

@Test func terminalLaunchScriptQuotesShellCommandForAppleScript() throws {
  // String(reflecting:) escapes ' as \', which AppleScript rejects (-2741), so the Terminal handoff never ran.
  let command = #"cd '/Users/x/Library/Application Support/ConstraintNative Runtime' && ./bin/constraint-native launch 'claude-code' --workspace '/tmp/it'\''s "here" \ ok'"#
  let literal = AppStore.appleScriptStringLiteral(command)
  var error: NSDictionary?
  let result = NSAppleScript(source: "return \(literal)")?.executeAndReturnError(&error)
  #expect(error == nil)
  #expect(result?.stringValue == command)
}
