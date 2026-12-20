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
    // Advanced discovery can probe installed executables. Defer it until the console opens.
  }

  func applicationWillTerminate(_ notification: Notification) {
    AppRuntimeBridge.store?.stopRuntime()
  }
}

@main
struct ConstraintNativeApp: App {
  @NSApplicationDelegateAdaptor(ConstraintNativeAppDelegate.self) private var appDelegate
  @StateObject private var store: AppStore
  @StateObject private var protection: ProtectionStore

  init() {
    NSApplication.shared.appearance = NSAppearance(named: .darkAqua)
    let appStore = AppStore()
    AppRuntimeBridge.store = appStore
    appStore.launchRuntimeSidecar()
    _store = StateObject(wrappedValue: appStore)
    let operatorStore = ProtectionStore(root: appStore.protectionRoot)
    operatorStore.start()
    _protection = StateObject(wrappedValue: operatorStore)
  }

  var body: some Scene {
    MenuBarExtra(protection.headline, systemImage: protection.active ? "checkmark.shield.fill" : "shield") {
      ProtectionMenu().environmentObject(protection)
    }

    Window("Constraint Native", id: "home") {
      ProtectionHome()
        .environmentObject(protection)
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
