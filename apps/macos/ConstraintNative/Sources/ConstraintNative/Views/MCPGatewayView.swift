import SwiftUI

struct MCPGatewayView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    DetailScaffold(
      title: "MCP Gateway",
      systemImage: "switch.2",
      subtitle: "Every MCP server and tool becomes inspectable, policy-bound, and path-signed before an agent can use it."
    ) {
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 300), spacing: 12)], spacing: 12) {
        ForEach(store.mcpServers) { server in
          MCPServerCard(server: server)
        }
      }

      CockpitPanel(title: "Gateway Policy", systemImage: "checkmark.shield") {
        Text("The launch default is deny-by-default: tools need an explicit policy, network stays denied, output is scanned for indirect prompt injection, and each invocation is linked into the proof path.")
          .foregroundStyle(.secondary)
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 180), spacing: 8)], spacing: 8) {
          MetricTile(title: "native reads", value: "capability scoped", systemImage: "doc.text.magnifyingglass", tint: FirewallTheme.accent)
          MetricTile(title: "upstream tools", value: "default denied", systemImage: "xmark.shield", tint: FirewallTheme.quarantined)
          MetricTile(title: "network", value: "denied", systemImage: "network.slash", tint: FirewallTheme.danger)
          MetricTile(title: "budget", value: latestBudget, systemImage: "gauge.with.dots.needle.50percent", tint: FirewallTheme.gold)
        }
        if let result = store.lastBrokerResult, result.status != "executed" {
          StatusLine(title: "last denial", value: result.errorCode ?? result.typedError ?? result.status, systemImage: "hand.raised", tint: FirewallTheme.quarantined)
        }
        HStack {
          Button {
            Task { await store.allowNativeReadPolicy() }
          } label: {
            Label("Approve Native Read Tool", systemImage: "checkmark.shield")
          }
          Button {
            store.selection = .paths
          } label: {
            Label("Inspect Paths", systemImage: "point.3.connected.trianglepath.dotted")
          }
        }
      }
    }
    .task {
      await store.refreshAll()
    }
  }

  private var latestBudget: String {
    if let remaining = store.lastBrokerResult?.budgetRemaining {
      return "\(remaining) left"
    }
    return "per grant"
  }
}

private struct MCPServerCard: View {
  let server: MCPServerManifest

  var body: some View {
    CockpitPanel(title: server.name, systemImage: "server.rack") {
      StatusLine(title: "id", value: server.serverId, systemImage: "number", tint: FirewallTheme.electric)
      StatusLine(title: "transport", value: server.transport, systemImage: "cable.connector")
      StatusLine(title: "command", value: server.command, systemImage: "apple.terminal")
      StatusLine(title: "state", value: server.enabled ? "enabled" : "disabled", systemImage: server.enabled ? "checkmark.circle" : "pause.circle", tint: server.enabled ? .green : .orange)
      Divider()
      ForEach(server.tools) { tool in
        HStack(alignment: .top, spacing: 10) {
          Image(systemName: icon(for: tool))
            .foregroundStyle(tint(for: tool))
            .frame(width: 18)
          VStack(alignment: .leading, spacing: 2) {
            Text(tool.name)
              .font(.headline)
            Text(tool.description.isEmpty ? "No description supplied." : tool.description)
              .font(.caption)
              .foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            if !tool.riskTags.isEmpty {
              Text(tool.riskTags.joined(separator: " · "))
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
          }
          Spacer()
        }
        .padding(.vertical, 4)
      }
    }
  }

  private func icon(for tool: MCPToolDescriptor) -> String {
    if tool.riskTags.contains("write") { return "square.and.pencil" }
    if tool.riskTags.contains("network") { return "network" }
    return "doc.text.magnifyingglass"
  }

  private func tint(for tool: MCPToolDescriptor) -> Color {
    if tool.riskTags.contains("write") { return FirewallTheme.danger }
    if tool.riskTags.contains("network") { return FirewallTheme.amber }
    return FirewallTheme.accent
  }
}
