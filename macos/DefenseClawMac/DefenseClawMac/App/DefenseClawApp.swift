// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

// DefenseClaw for macOS — app entry. Menu-bar-first (spec §5):
// MenuBarExtra always present; main window hides to the menu bar on close;
// Dock icon presence is a runtime setting (NSApp activation policy).

import SwiftUI
import ServiceManagement
import UserNotifications

@main
struct DefenseClawApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var appState: AppState

    init() {
        ActionReviewWindow.runIfRequested()
        CLIProcessGroupLauncher.execIfRequested()
        GatewayAdministratorClient.removeRetiredPreferences()
        let state = AppState()
        _appState = State(initialValue: state)
        AppDelegate.startApplication = { [weak state] in state?.start() }
    }

    @ViewBuilder
    private func goButton(_ panel: PanelID, index: Int) -> some View {
        let button = Button(panel.title) { appState.selectedPanel = panel }
        if index < 9 {
            button.keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: .command)
        } else if index == 9 {
            button.keyboardShortcut("0", modifiers: .command)
        } else {
            button
        }
    }

    var body: some Scene {
        Window("DefenseClaw", id: "main") {
            MainWindow()
                .environment(appState)
                .frame(minWidth: 980, minHeight: 640)
                .onAppear { appState.start() }
        }
        .defaultSize(width: 1180, height: 760)
        .commands {
            // DefenseClaw has one primary dashboard. The singleton Window scene
            // lets the menu bar restore it without creating duplicate dashboards.
            CommandGroup(replacing: .newItem) { }
            CommandGroup(after: .appSettings) {
                Button("Check for Updates…") {
                    Task { await appState.checkForUpdates(force: true) }
                    // Surface the result where the versions live: Settings ▸ General.
                    if NSApp.responds(to: Selector(("showSettingsWindow:"))) {
                        NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
                    }
                }
                .disabled(appState.updateOperationInProgress)
            }
            CommandGroup(after: .toolbar) {
                Button("Refresh") {
                    NotificationCenter.default.post(name: .dcRefreshPanel, object: nil)
                }
                .keyboardShortcut("r", modifiers: .command)

                Button("Command Palette…") {
                    appState.commandPalettePresented = true
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])

                // The TUI's `m` key: step the shared connector filter
                // All → conn0 → conn1 → … → All across every panel.
                Button("Next Connector Filter") {
                    appState.cycleConnectorFilter()
                }
                .keyboardShortcut("m", modifiers: [.command, .shift])
                .disabled(appState.activeConnectorNames.count <= 1)

                Divider()
            }
            // Follows the sidebar: ⌘1–⌘9 then ⌘0 for the first ten panels.
            CommandMenu("Go") {
                let ordered = PanelID.sidebarGroups.flatMap(\.panels)
                ForEach(Array(PanelID.sidebarGroups.enumerated()), id: \.offset) { groupIndex, group in
                    if groupIndex > 0 { Divider() }
                    ForEach(group.panels) { panel in
                        goButton(panel, index: ordered.firstIndex(of: panel) ?? ordered.count)
                    }
                }
            }
            CommandMenu("Gateway") {
                Button(AppState.gatewayActionTitle("Start")) { appState.runGatewayLifecycle("start") }
                    .disabled(appState.gatewayReachable || appState.gatewayLifecycleLocked)
                Button(AppState.gatewayActionTitle("Restart")) { appState.runGatewayLifecycle("restart") }
                    .disabled(!appState.gatewayReachable || appState.gatewayLifecycleLocked)
                Button(AppState.gatewayActionTitle("Stop") + "…") { appState.requestGatewayStop() }
                    .disabled(!appState.gatewayReachable || appState.gatewayLifecycleLocked)
                Divider()
                Button("Gateway Settings…") {
                    appState.selectedSettingsTab = .connection
                    if NSApp.responds(to: Selector(("showSettingsWindow:"))) {
                        NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
                    }
                }
            }
            CommandMenu("Actions") {
                Button("Run Health Check") {
                    appState.selectedPanel = .overview
                    DispatchQueue.main.async {
                        NotificationCenter.default.post(name: .dcRunHealthCheck, object: nil)
                    }
                }
                .keyboardShortcut("h", modifiers: [.command, .shift])
                .disabled(!appState.installationMutationsAllowed)

                Button("Scan AI Components") {
                    appState.selectedPanel = .aiDiscovery
                    DispatchQueue.main.async {
                        NotificationCenter.default.post(name: .dcScanAIDiscovery, object: nil)
                    }
                }
                .keyboardShortcut("a", modifiers: [.command, .shift])
                .disabled(
                    !appState.gatewayReachable
                        || appState.scanInFlight
                        || !appState.installationMutationsAllowed
                )

                Button("Diagnose in Background") {
                    appState.runBackgroundDiagnose()
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(appState.diagnoseRunning || !appState.installationMutationsAllowed)

                Divider()

                // The TUI's Y yank / Ctrl+S export, on Command like the rest
                // of the Mac.
                Button("Copy Last Command Output") {
                    appState.copyLastCommandOutput()
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])

                Button("Export Last Command Output…") {
                    appState.exportLastCommandOutput()
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(!appState.installationMutationsAllowed)
            }
            CommandGroup(replacing: .help) {
                Link(
                    "DefenseClaw Help",
                    destination: URL(string: "https://cisco-ai-defense.github.io/defenseclaw/docs/")!
                )
            }
        }

        MenuBarExtra {
            MenuBarPopover()
                .environment(appState)
        } label: {
            MenuBarIcon()
                .environment(appState)
        }
        .menuBarExtraStyle(.window)

        Settings {
            AppSettingsView()
                .environment(appState)
        }
    }
}

// Custom template shields (Assets.xcassets) — system tints them for the
// menu bar's light/dark/active states.
private struct MenuBarIcon: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        // Kept to plain Image/Text, as on main: MenuBarExtra labels are only
        // documented to render those, so no modifiers are added here.
        switch appState.menuBarState {
        case .healthy:
            Image("MenuBarShield")
        case .alerting(let count):
            Image("MenuBarShieldFill")
            Text("\(count)")
        case .degraded:
            Image("MenuBarShieldHalf")
        case .offline:
            Image("MenuBarShieldSlash")
        case .scanning:
            Image("MenuBarShield")
            Image(systemName: "arrow.triangle.2.circlepath")
        case .paused:
            Image("MenuBarShield")
            Image(systemName: "pause.fill")
        }
        if appState.visualMonitor.active {
            Image(systemName: "dot.radiowaves.left.and.right")
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    static var recreateMainWindow: (() -> Void)?
    /// Set by AppState: (action identifier, userInfo) of a sandbox notification response.
    static var sandboxNotificationHandler: ((String, [AnyHashable: Any]) -> Void)?
    static let sandboxBlockedCategory = SandboxNotificationCategories.blocked
    static let sandboxReviewCategory = SandboxNotificationCategories.review
    static let sandboxUnblockAction = SandboxNotificationCategories.unblockAction
    static let sandboxOpenAction = SandboxNotificationCategories.openAction
    static var startApplication: (() -> Void)?
    private var miniaturizeObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        applyActivationPolicy()
        // Restored minimized/hidden windows may not call onAppear until opened.
        // Gateway startup belongs to the application lifecycle, independently.
        Self.startApplication?()
        DCToolbarQuickHelpMonitor.shared.start()
        registerSandboxNotificationCategories()

        // Optional hide-instead-of-minimize behavior. Standard macOS minimize is
        // the default; people can opt into a menu-bar-only transition in Settings.
        miniaturizeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didMiniaturizeNotification, object: nil, queue: .main
        ) { notification in
            guard UserDefaults.standard.object(forKey: "hideOnMinimize") as? Bool ?? false,
                  let window = notification.object as? NSWindow,
                  !(window is NSPanel)
            else { return }
            // Order the miniaturized window out (removes its Dock tile) and
            // drop to a menu-bar-only accessory app. The window stays in its
            // miniaturized state; openMainWindow() deminiaturizes on reopen.
            // (Deminiaturizing here instead races orderOut and re-shows it.)
            window.orderOut(nil)
            NSApp.setActivationPolicy(.accessory)
        }
    }

    /// The menu bar is the app's persistent anchor: closing the main window
    /// (red X) NEVER terminates the process — only "Quit" from the menu bar
    /// popover (or ⌘Q, which routes through NSApp.terminate) ends it.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Tidy the Dock when the icon is hidden: drop to a pure menu-bar agent
        // so no empty Dock tile lingers. With the Dock icon shown, keep the
        // tile so the window can be reopened by clicking it.
        let showDock = UserDefaults.standard.object(forKey: "showDockIcon") as? Bool ?? true
        if !showDock {
            NSApp.setActivationPolicy(.accessory)
        }
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { AppDelegate.openMainWindow() }
        return true
    }

    /// Blocked-destination notifications carry Unblock (this sandbox only,
    /// and only on an unlocked Mac; "always" stays a confirmed choice in the
    /// app), asks carry Review. See SandboxNotificationCategories.
    private func registerSandboxNotificationCategories() {
        let center = UNUserNotificationCenter.current()
        center.setNotificationCategories(SandboxNotificationCategories.all)
        center.delegate = self
    }

    nonisolated private static func isSandboxCategory(_ category: String) -> Bool {
        SandboxNotificationCategories.isSandboxCategory(category)
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let content = response.notification.request.content
        guard Self.isSandboxCategory(content.categoryIdentifier) else { return }
        let action = response.actionIdentifier
        let host = (content.userInfo["host"] as? String) ?? ""
        let sandbox = (content.userInfo["sandbox"] as? String) ?? ""
        let kind = (content.userInfo["kind"] as? String) ?? ""
        await MainActor.run {
            AppDelegate.sandboxNotificationHandler?(action, ["host": host, "sandbox": sandbox, "kind": kind])
        }
    }

    /// Sandbox notifications also show while the app is frontmost (a block is
    /// actionable now); every other notification keeps the default behavior.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        Self.isSandboxCategory(notification.request.content.categoryIdentifier) ? [.banner, .list, .sound] : []
    }

    func applyActivationPolicy() {
        let showDock = UserDefaults.standard.object(forKey: "showDockIcon") as? Bool ?? true
        UserDefaults.standard.set(showDock, forKey: "showDockIconResolved")
        NSApp.setActivationPolicy(showDock ? .regular : .accessory)
    }

    static func openMainWindow() {
        prepareForMainWindowPresentation()
        for window in NSApp.windows where window.identifier?.rawValue.contains("main") == true {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
            return
        }
        // A non-main utility window must never be promoted as the dashboard.
        // Ask SwiftUI to recreate the released singleton window instead.
        recreateMainWindow?()
    }

    static func prepareForMainWindowPresentation() {
        NSApp.setActivationPolicy(
            (UserDefaults.standard.object(forKey: "showDockIcon") as? Bool ?? true) ? .regular : .accessory
        )
        NSApp.activate(ignoringOtherApps: true)
    }
}

extension Notification.Name {
    static let dcRefreshPanel = Notification.Name("dcRefreshPanel")
    static let dcRunHealthCheck = Notification.Name("dcRunHealthCheck")
    static let dcScanAIDiscovery = Notification.Name("dcScanAIDiscovery")
}
