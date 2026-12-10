import SwiftUI

struct ContentView: View {
  @EnvironmentObject private var store: AppStore

  var body: some View {
    NavigationSplitView {
      SidebarView(selection: $store.selection)
    } detail: {
      switch store.selection ?? .cockpit {
      case .cockpit:
        CockpitView()
      case .agents:
        AgentsView()
      case .mcpGateway:
        MCPGatewayView()
      case .paths:
        PathsView()
      case .runs:
        RunsView()
      case .plugins:
        PluginsView()
      case .memory:
        MemoryView()
      case .evolution:
        EvolutionView()
      case .gauntlet:
        GauntletView()
      case .trust:
        TrustView()
      case .research:
        ResearchView()
      case .settings:
        SettingsView()
      }
    }
    .toolbar {
      ToolbarItemGroup {
        Button {
          Task { await store.startRuntime() }
        } label: {
          Label(store.statusMessage.contains("Port \(store.runtimePort)") ? "Retry Runtime" : "Start Runtime", systemImage: "play.fill")
        }

        Button {
          Task { await store.refreshAll() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
      }
    }
    .safeAreaInset(edge: .bottom) {
      Text(store.statusMessage)
        .font(.caption)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal)
        .padding(.vertical, 6)
        .background(FirewallTheme.panelStrong)
    }
    .preferredColorScheme(.dark)
    .tint(FirewallTheme.accent)
    .sheet(isPresented: $store.showFirstRunWizard) {
      FirstRunWizardView()
        .environmentObject(store)
        .interactiveDismissDisabled(!store.hasCompletedFirstRun)
    }
    .task {
      await store.bootstrap()
    }
  }
}
