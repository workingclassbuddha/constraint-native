import AppKit
import SwiftUI

@MainActor
private enum AppRuntimeBridge {
  static var store: AppStore?
}

@MainActor
private final class ConstraintNativeAppDelegate: NSObject, NSApplicationDelegate {
  func applicationDidFinishLaunching(_ notification: Notification) {
    AppRuntimeBridge.store?.launchRuntimeSidecar()
    Task {
      await AppRuntimeBridge.store?.bootstrap()
    }
  }

  func applicationWillTerminate(_ notification: Notification) {
    AppRuntimeBridge.store?.stopRuntime()
  }
}

@main
struct ConstraintNativeApp: App {
  @NSApplicationDelegateAdaptor(ConstraintNativeAppDelegate.self) private var appDelegate
  @StateObject private var store: AppStore

  init() {
    NSApplication.shared.appearance = NSAppearance(named: .darkAqua)
    let appStore = AppStore()
    AppRuntimeBridge.store = appStore
    appStore.launchRuntimeSidecar()
    _store = StateObject(wrappedValue: appStore)
  }

  var body: some Scene {
    WindowGroup("Constraint Native") {
      ContentView()
        .environmentObject(store)
    }
    .commands {
      CommandMenu("Runtime") {
        Button("Start Runtime") {
          Task { await store.startRuntime() }
        }
        .keyboardShortcut("r", modifiers: [.command, .shift])

        Button("Refresh") {
          Task { await store.refreshAll() }
        }
        .keyboardShortcut("r")
      }
    }

    Settings {
      SettingsView()
        .environmentObject(store)
    }
  }
}
