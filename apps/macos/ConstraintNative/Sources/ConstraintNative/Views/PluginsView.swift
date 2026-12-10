import SwiftUI

struct PluginsView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(title: "Plugins", systemImage: "puzzlepiece.extension") {
      RuntimeStatusView()
      ApprovalBannerView()

      CockpitPanel(title: "Safe Tool Lifecycle", systemImage: "arrow.forward.circle") {
        Text("Bundled strict tools run through the native runner. Python and MCP adapters are compatibility-only and require explicit approval before execution.")
          .foregroundStyle(.secondary)
        HStack(spacing: 10) {
          ForEach(["Install", "Enable", "Grant", "Run", "Inspect"], id: \.self) { step in
            Label(step, systemImage: icon(for: step))
              .frame(maxWidth: .infinity)
              .padding(.vertical, 8)
              .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 8))
          }
        }
      }

      CockpitPanel(title: "Install", systemImage: "square.and.arrow.down") {
        HStack {
          TextField("Plugin source path", text: $store.pluginSourcePath)
            .textFieldStyle(.roundedBorder)
          Button {
            store.useBundledRepoInspector()
          } label: {
            Label("Use Bundled", systemImage: "folder")
          }
          Button("Install Repo Inspector") {
            Task { await store.installPlugin() }
          }
          .buttonStyle(.borderedProminent)
          .disabled(!store.runtimeConnected)
        }
      }

      if store.plugins.isEmpty {
        ContentUnavailableView("No Plugins", systemImage: "puzzlepiece.extension", description: Text("Install the bundled Repo Inspector from plugins/repo-inspector."))
      } else {
        List(store.plugins) { plugin in
          HStack(alignment: .center, spacing: 14) {
            Image(systemName: "puzzlepiece.extension")
              .foregroundStyle(.secondary)
              .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
              Text(plugin.name)
              Text("\(plugin.id) · \(protocolBoundaryLabel(plugin.protocol)) · \(plugin.enabled ? "enabled" : plugin.quarantined ? "quarantined" : "disabled")")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
            Spacer()
            Text(protocolBoundaryLabel(plugin.protocol))
              .font(.caption2.weight(.semibold))
              .padding(.horizontal, 8)
              .padding(.vertical, 4)
              .background(protocolBoundaryTint(plugin.protocol).opacity(0.12), in: Capsule())
              .foregroundStyle(protocolBoundaryTint(plugin.protocol))
            Button("Enable") {
              Task { await store.enable(plugin) }
            }
            Button("Grant") {
              Task { await store.grantRead(plugin) }
            }
            Button("Run") {
              Task { await store.runInspect(plugin) }
            }
            Button("Disable") {
              Task { await store.disable(plugin) }
            }
            Button {
              store.selection = .paths
              Task { await store.selectPath("plugin_\(plugin.id)") }
            } label: {
              Label("Inspect", systemImage: "sidebar.right")
            }
          }
        }
        .frame(minHeight: 260)
      }

      CockpitPanel(title: "Tool Run", systemImage: "terminal") {
        Text("The grant below is the blast-radius contract. Read-only grants can inspect files; memory persistence and compatibility adapters require their own approvals.")
          .foregroundStyle(.secondary)
        HStack {
          TextField("Working directory", text: $store.pluginRunCwd)
            .textFieldStyle(.roundedBorder)
          TextField("Path", text: $store.pluginRunPath)
            .textFieldStyle(.roundedBorder)
          Button("Persist") {
            if let plugin = store.plugins.first(where: { $0.enabled }) {
              Task { await store.runInspect(plugin, persistMemory: true) }
            }
          }
        }
        if let plugin = store.plugins.first(where: { $0.enabled }) {
          StatusLine(title: "active boundary", value: protocolBoundaryLabel(plugin.protocol), systemImage: plugin.protocol == "strict-native-json" ? "checkmark.shield" : "exclamationmark.shield", tint: protocolBoundaryTint(plugin.protocol))
          if plugin.protocol != "strict-native-json" {
            StatusLine(title: "compatibility approval", value: "plugin.compatibility.run required", systemImage: "hand.raised", tint: FirewallTheme.quarantined)
          }
        } else {
          Label("No enabled plugin", systemImage: "exclamationmark.triangle")
            .font(.headline)
            .foregroundStyle(FirewallTheme.quarantined)
          Text("Enable and grant the bundled Repo Inspector before running a tool.")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        if let grant = store.lastGrant {
          Text("Grant \(grant.grantId) · \(grant.scopes.joined(separator: ", "))")
            .font(.caption)
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
        }
        if let result = store.lastBrokerResult {
          BrokerResultView(result: result)
        }
      }

      ForEach(store.plugins) { plugin in
        if let report = store.riskReport(for: plugin), !report.deniedReasons.isEmpty {
          RiskReportView(plugin: plugin, report: report)
        }
      }
    }
  }

  private func icon(for step: String) -> String {
    switch step {
    case "Install": return "square.and.arrow.down"
    case "Enable": return "power"
    case "Grant": return "key"
    case "Run": return "play"
    default: return "point.3.connected.trianglepath.dotted"
    }
  }
}

struct RuntimeStatusView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    if !store.runtimeConnected {
      HStack(spacing: 12) {
        Image(systemName: "bolt.slash")
          .foregroundStyle(.orange)
        VStack(alignment: .leading, spacing: 2) {
          Text("Runtime is offline")
            .font(.headline)
          Text("Start the local sidecar before installing or running plugins.")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Spacer()
        Button("Start Runtime") {
          Task { await store.startRuntime() }
        }
        .buttonStyle(.borderedProminent)
      }
      .padding()
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
    }
  }
}

struct BrokerResultView: View {
  let result: BrokerToolResult

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Label(result.ok ? "Executed" : result.status, systemImage: result.ok ? "checkmark.circle" : "xmark.octagon")
          .foregroundStyle(result.ok ? .green : .red)
        Spacer()
        Text(result.sandboxMode ?? "unsandboxed")
          .font(.caption)
          .foregroundStyle(.secondary)
      }
      if let error = result.typedError {
        Text(error)
          .foregroundStyle(.secondary)
      }
      if let sandbox = result.sandboxReport {
        Text("\(sandbox.mode) · reads \(readContainmentLabel(sandbox.readContainment)) · writes \(sandbox.allowedWritePaths.count)")
          .font(.caption)
          .foregroundStyle(.secondary)
        if !sandbox.compatibilityGrants.isEmpty {
          Text("Compatibility grants: \(sandbox.compatibilityGrants.joined(separator: ", "))")
            .font(.caption2)
            .foregroundStyle(FirewallTheme.quarantined)
        }
      }
      if !result.approvalIds.isEmpty {
        Text("Approvals: \(result.approvalIds.joined(separator: ", "))")
          .font(.caption2)
          .foregroundStyle(FirewallTheme.quarantined)
          .textSelection(.enabled)
      }
      if let pathEventId = result.pathEventId {
        Text("Path event: \(pathEventId)")
          .font(.caption2)
          .foregroundStyle(FirewallTheme.verified)
          .textSelection(.enabled)
      }
      Text(result.output.isEmpty ? "No output" : result.output)
        .font(.system(.caption, design: .monospaced))
        .lineLimit(8)
        .textSelection(.enabled)
    }
    .padding()
    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
  }
}

struct RiskReportView: View {
  let plugin: PluginManifest
  let report: PluginRiskReport

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Label("\(plugin.name) risk report", systemImage: "exclamationmark.triangle")
        .font(.headline)
      ForEach(report.deniedReasons, id: \.self) { reason in
        Text(reason)
          .foregroundStyle(.secondary)
      }
    }
    .padding()
    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
  }
}
