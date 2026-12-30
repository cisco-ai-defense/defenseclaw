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

// Root observable state + tiered RefreshEngine (spec §3.2/§3.3).
// Pulse tier feeds the menu bar icon, Overview health, and new-alert detection.

import CoreGraphics
import Foundation
import Observation
import SwiftUI
import UserNotifications

enum MenuBarState {
    case healthy, alerting(count: Int), degraded, offline, scanning, paused
}

enum PanelID: String, CaseIterable, Identifiable {
    case overview, alerts, logs, audit, activity
    case skills, mcps, plugins, tools, policies
    case inventory, aiDiscovery, aiRuntime, registries
    case setup
    case sandboxes, computerUse
    case routing, substrate

    var id: String { rawValue }

    /// Sidebar order, shared by the main window and the Go menu so ⌘1–⌘9/⌘0
    /// always follow what is on screen. An empty title is an unlabeled group.
    static let sidebarGroups: [(title: String, panels: [PanelID])] = [
        ("", [.overview]),
        ("Monitor", [.alerts, .logs, .audit]),
        ("Protect", [.policies, .sandboxes, .skills, .mcps, .plugins, .tools, .computerUse]),
        ("Discover", [.inventory, .aiDiscovery, .aiRuntime, .registries]),
        ("System", [.setup, .routing, .substrate, .activity]),
    ]

    var title: String {
        switch self {
        case .overview: "Overview"
        case .alerts: "Alerts"
        case .logs: "Logs"
        case .audit: "Audit"
        case .activity: "Activity"
        case .skills: "Skills"
        case .mcps: "MCP Servers"
        case .plugins: "Plugins"
        case .tools: "Tools"
        case .policies: "Policies"
        case .inventory: "Inventory"
        case .aiDiscovery: "AI Discovery"
        case .aiRuntime: "Runtime Sensors"
        case .registries: "Registries"
        case .setup: "Setup"
        case .sandboxes: "Sandboxes"
        case .computerUse: "Computer Use"
        case .routing: "Model Routing"
        case .substrate: "Agent Substrate"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: "gauge.with.dots.needle.50percent"
        case .alerts: "exclamationmark.shield"
        case .logs: "text.alignleft"
        case .audit: "checklist"
        case .activity: "clock.arrow.circlepath"
        case .skills: "wand.and.stars"
        case .mcps: "server.rack"
        case .plugins: "puzzlepiece.extension"
        case .tools: "wrench.and.screwdriver"
        case .policies: "list.bullet.rectangle.portrait"
        case .inventory: "shippingbox"
        case .aiDiscovery: "sparkle.magnifyingglass"
        case .aiRuntime: "waveform.path.ecg"
        case .registries: "books.vertical"
        case .setup: "gearshape.2"
        case .sandboxes: "cube.transparent"
        case .computerUse: "hand.raised"
        case .routing: "arrow.triangle.branch"
        case .substrate: "server.rack"
        }
    }
}

enum AppSettingsTab: Hashable {
    case general
    case monitoring
    case visualMonitoring
    case notifications
    case connection
}

enum AlertPanelRequest: Equatable {
    case all
    case blocks
}

enum SettingsKeys {
    static let pulseInterval = "pulseInterval"
    static let backgroundInterval = "backgroundInterval"
    static let backgroundMonitoring = "backgroundMonitoring"
    static let notifyCritical = "notifyCritical"
    static let notifyHigh = "notifyHigh"
    static let notifyGatewayOffline = "notifyGatewayOffline"
    static let notifySandboxEvents = "notifySandboxEvents"
    static let seenAlertHighWater = "seenAlertHighWater"
}

struct LogPanelRequest: Equatable {
    var stream: LogStream = .gateway
    var preset: LogPreset
    var actionFilter: String = "all"
    var eventTypeFilter: String = "all"
}

@Observable
@MainActor
final class AppState {
    // Data layer singletons
    let configStore: ConfigStore
    let gateway: GatewayClient
    private(set) var audit: AuditStore
    private(set) var stream: EventStreamReader
    let cli: CLIRunner
    let activity: CommandActivityStore
    let updater = UpdateChecker()
    let visualMonitor = VisualMonitor()
    private var automaticVisualMonitoring = VisualMonitoringPreference.load()
    private var skydiveRunning = false
    private var automaticVisualIssue: String?
    @ObservationIgnored private let skydiveProcess = SkydiveProcessMonitor()
    @ObservationIgnored private var visualReconcileTask: Task<Void, Never>?
    @ObservationIgnored private var visualReconcilePending = false
    private(set) var installationContext: InstallationContext
    /// Source-root marker left by a source (checkout) install, if present.
    /// install.sh would replace that runtime, so the app never runs it here.
    private(set) var sourceRuntimeMarker: String?
    /// Changes before any path-owning actor is rebound. View-local async
    /// loaders capture this value and discard results from the old install.
    @ObservationIgnored private(set) var installationGeneration = 0
    private var installationBindInProgress = false
    @ObservationIgnored private var pendingInstallationBind: InstallationContext?
    @ObservationIgnored private var installationBindWaiters: [CheckedContinuation<Void, Never>] = []
    @ObservationIgnored private var runtimeManagedConfigPaths: Set<String> = []

    var visualMonitoringAvailable: Bool {
        installationContext.permitsMutation && !installationBindInProgress
    }

    var visualMonitoringEnabled: Bool { automaticVisualMonitoring.enabled }
    var visualMonitoringRules: [VisualMonitoringRule] { automaticVisualMonitoring.rules }
    var automaticVisualHoldEnabled: Bool { automaticVisualMonitoring.holdDesktopOnMatch }
    var canResumeSkydiveMonitoring: Bool {
        visualMonitoringEnabled && visualMonitoringAvailable && skydiveRunning && !visualMonitor.active && !visualMonitor.busy
    }

    var visualMonitoringStatus: (title: String, detail: String?) {
        guard visualMonitoringEnabled else { return ("Off", nil) }
        if visualMonitor.holdingDesktop { return ("Desktop hold", visualMonitor.status) }
        guard skydiveRunning else { return ("Waiting for a verified Skydive app", nil) }
        if visualMonitor.active { return ("Monitoring display", visualMonitor.status) }
        return ("Skydive is open", automaticVisualIssue ?? (visualMonitor.status == "Off" ? nil : visualMonitor.status))
    }

    func saveVisualRules(_ rules: [VisualMonitoringRule]) throws {
        guard visualMonitoringAvailable, !visualMonitor.active, !visualMonitor.busy else {
            throw VisualMonitoringSetupError.settingsUnavailable
        }
        let trimmed = rules.map(\.trimmed)
        guard VisualMonitoringPreference.validRules(trimmed) else { throw VisualMonitoringSetupError.invalidRules }
        automaticVisualMonitoring = VisualMonitoringPreference(
            enabled: visualMonitoringEnabled, rules: trimmed, holdDesktopOnMatch: automaticVisualHoldEnabled
        )
        automaticVisualMonitoring.save()
        updateSkydiveProcessWatch()
    }

    func enableVisualMonitoring(rules: [VisualMonitoringRule], apiKey: String?, holdDesktopOnMatch: Bool) async throws {
        guard visualMonitoringAvailable, !visualMonitor.active, !visualMonitor.busy else {
            throw VisualMonitoringSetupError.settingsUnavailable
        }
        let trimmed = rules.map(\.trimmed)
        guard VisualMonitoringPreference.validRules(trimmed) else { throw VisualMonitoringSetupError.invalidRules }
        guard trimmed.contains(where: \.isActive) else { throw VisualMonitoringSetupError.noActiveRules }
        let supplied = apiKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        do {
            if supplied.isEmpty {
                guard let saved = try VisualJevKey.read(), VisualJevKey.isValid(saved) else {
                    throw VisualMonitoringSetupError.missingKey
                }
            } else {
                guard VisualJevKey.isValid(supplied) else { throw VisualMonitoringSetupError.invalidKey }
                try VisualJevKey.store(supplied)
            }
        } catch let error as VisualMonitoringSetupError {
            throw error
        } catch {
            throw VisualMonitoringSetupError.keychainUnavailable
        }
        automaticVisualMonitoring = VisualMonitoringPreference(
            enabled: true, rules: trimmed, holdDesktopOnMatch: holdDesktopOnMatch
        )
        automaticVisualMonitoring.save()
        if !CGPreflightScreenCaptureAccess() { _ = CGRequestScreenCaptureAccess() }
        updateSkydiveProcessWatch()
    }

    func disableVisualMonitoring() async {
        guard visualMonitoringAvailable, !visualMonitor.holdingDesktop else { return }
        automaticVisualMonitoring.enabled = false
        automaticVisualMonitoring.save()
        updateSkydiveProcessWatch()
        if visualMonitor.isAutomatic { await visualMonitor.stop(message: "Off") }
    }

    func forgetVisualMonitoringKey() async throws {
        guard visualMonitoringAvailable, !visualMonitor.active, !visualMonitor.busy else {
            throw VisualMonitoringSetupError.settingsUnavailable
        }
        await disableVisualMonitoring()
        do { try VisualJevKey.remove() } catch { throw VisualMonitoringSetupError.keychainUnavailable }
    }

    func resumeSkydiveMonitoring() {
        guard canResumeSkydiveMonitoring else { return }
        if !CGPreflightScreenCaptureAccess() { _ = CGRequestScreenCaptureAccess() }
        reconcileSkydiveMonitoring()
    }

    func stopVisualMonitoring() async {
        if visualMonitor.holdingDesktop || !visualMonitor.isAutomatic {
            await visualMonitor.stop()
        } else {
            await disableVisualMonitoring()
        }
    }

    private func updateSkydiveProcessWatch() {
        guard hasStarted, visualMonitoringEnabled, visualMonitoringAvailable else {
            skydiveProcess.stop()
            skydiveRunning = false
            return
        }
        skydiveProcess.start { [weak self] running in
            guard let self else { return }
            skydiveRunning = running
            if !running {
                Task { [weak self] in await self?.visualMonitor.stopIfAutomaticAuthorizationEnded() }
            }
            reconcileSkydiveMonitoring()
        }
    }

    private var skydiveCaptureAuthorization: SkydiveProcessMonitor.CaptureAuthorization? {
        guard visualMonitoringEnabled, installationContext.permitsMutation else { return nil }
        return skydiveProcess.captureAuthorization()
    }

    private func reconcileSkydiveMonitoring() {
        visualReconcilePending = true
        guard visualReconcileTask == nil else { return }
        visualReconcileTask = Task { [weak self] in
            guard let self else { return }
            defer { visualReconcileTask = nil }
            while visualReconcilePending {
                visualReconcilePending = false
                await updateSkydiveCapture()
            }
        }
    }

    private func updateSkydiveCapture() async {
        automaticVisualIssue = nil
        await visualMonitor.waitForStop()
        guard !visualMonitor.holdingDesktop else { return }
        await visualMonitor.stopIfAutomaticAuthorizationEnded()
        guard let authorization = skydiveCaptureAuthorization else { return }
        guard !visualMonitor.active, !visualMonitor.busy else { return }
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
              session[kCGSessionOnConsoleKey as String] as? Bool == true,
              session[kCGSessionLoginDoneKey as String] as? Bool == true else {
            automaticVisualIssue = "Resume monitoring from the active macOS desktop."
            return
        }
        guard CGPreflightScreenCaptureAccess() else {
            automaticVisualIssue = "Allow DefenseClaw to record the screen in macOS System Settings, then resume monitoring."
            return
        }
        let key: String
        do {
            guard let saved = try VisualJevKey.read(), VisualJevKey.isValid(saved) else {
                automaticVisualIssue = "Save a TypeSafe API key to use Skydive monitoring."
                return
            }
            key = saved
        } catch {
            automaticVisualIssue = VisualMonitoringSetupError.keychainUnavailable.errorDescription
            return
        }
        await visualMonitor.start(
            rules: automaticVisualMonitoring.activeRules, key: key, holdDesktopOnMatch: automaticVisualHoldEnabled,
            automaticSkydive: { [weak self] in
                self?.skydiveCaptureAuthorization == authorization ? authorization.process : nil
            },
            onAutomaticResume: { [weak self] in self?.reconcileSkydiveMonitoring() }
        ) { [weak self] message in
            self?.notify(title: "DefenseClaw Screen Monitoring", body: message, id: UUID().uuidString)
        }
    }

    func codexNativeReviewStatus(generation: Int) async throws -> CodexNativeReviewStatus {
        guard installationSnapshotIsCurrent(generation), !Task.isCancelled else { throw CancellationError() }
        let status = try await gateway.codexNativeReviewStatus()
        guard installationSnapshotIsCurrent(generation), !Task.isCancelled else { throw CancellationError() }
        return status
    }

    func startVisualMonitor(rules: [VisualJevRule], key: String, holdDesktopOnMatch: Bool) async {
        guard visualMonitoringAvailable, !visualMonitoringEnabled else { return }
        await visualMonitor.start(
            rules: rules, key: key, holdDesktopOnMatch: holdDesktopOnMatch
        ) { [weak self] message in
            self?.notify(title: "DefenseClaw Screen Monitoring", body: message, id: UUID().uuidString)
        }
    }

    var installationMutationsAllowed: Bool { installationContext.permitsMutation }
    var installationReadOnlyReason: String? { installationContext.accessMode.reason }
    var installationContextSwitchAllowed: Bool {
        !installationBindInProgress
            && !gatewayStartupInProgress
            && !firstRunSetupInProgress
            && !updateOperationInProgress
            && !runtimeVersionCheckInProgress
            && !scanInFlight
            && !diagnoseRunning
            && scannerFixInFlight.isEmpty
            && connectorSetupInFlight.isEmpty
            && !enforcementInventoryInProgress
            && gatewayLifecycleCommandsInFlight == 0
            && !activity.entries.contains(where: { $0.status == .running })
    }

    // Install / update state. The app and the runtime (CLI + gateway) ship as
    // one release, and that release's install.sh updates both.
    /// Latest release from the last successful check.
    var latestRelease: ReleaseInfo?
    var updateBannerDismissed = false
    var updateCheckInProgress = false
    /// True when the last release lookup failed (offline / GitHub rate limit) —
    /// "Up to date" must not be claimed on a failed check.
    var lastCheckFailed = false
    /// Pulse checks are throttled because GitHub's unauthenticated API is
    /// limited. Each launch refreshes once because release details are not
    /// persisted.
    @ObservationIgnored @AppStorage("lastUpdateCheckTime") private var lastUpdateCheckTime: Double = 0
    @ObservationIgnored private var releaseCheckedThisLaunch = false
    /// install.sh progress, shared by the first-run sheet, Settings, and the
    /// update banner.
    var installerState: InstallerState = .idle
    /// install.sh replaced this bundle; the running process is the old version.
    var relaunchPending = false

    // DefenseClaw runtime (CLI + gateway) detection
    var installedRuntimeVersion: String?
    var runtimeSetupCommands: Set<String>?
    var runtimeDiscoveryCommands: Set<String>?
    var runtimeVersionCheckInProgress = false
    var runtimeVersionError: String?
    /// First-run sheet dismissal for this launch (Open Activity / Esc); the
    /// sheet re-presents next launch while no configuration exists.
    var firstRunDismissed = false
    /// Stop is the one gateway action that removes live monitoring, so both
    /// entry points (Overview and the Gateway menu) ask first. The main
    /// window presents the dialog.
    var gatewayStopConfirmationPresented = false
    /// The installation generation the open Stop confirmation was asked for.
    /// An installation switch closes the dialog, and a confirm that outlives
    /// the switch is refused.
    @ObservationIgnored private var gatewayStopRequestGeneration: Int?
    /// Gateway lifecycle claims taken by claimGatewayLifecycle and not yet
    /// released. runReleaseInstaller refuses while any exist; the Activity row
    /// appears only after the runner reservation, so the entries list cannot.
    @ObservationIgnored private var gatewayLifecycleCommandsInFlight = 0
    var firstRunSetupInProgress = false
    var firstRunSetupNeedsCompletion = false
    @ObservationIgnored private var alertRefreshInProgress = false

    var sourceRuntimeNotice: String? {
        sourceRuntimeMarker.map {
            "A source DefenseClaw installation was detected (\($0)). The app will not install over it; update it through its source workflow."
        }
    }

    /// The latest release when it is newer than this app or the installed
    /// runtime; install.sh brings both to that version.
    var availableUpdate: ReleaseInfo? {
        guard let latestRelease else { return nil }
        let installed = [UpdateChecker.currentVersion] + [installedRuntimeVersion].compactMap { $0 }
        return installed.contains { UpdateChecker.isNewer(latestRelease.version, than: $0) } ? latestRelease : nil
    }

    /// install.sh swaps this bundle — and the app restarts — only when the
    /// update is newer than the running app.
    var updateRestartsApp: Bool {
        availableUpdate.map { UpdateChecker.isNewer($0.version, than: UpdateChecker.currentVersion) } ?? false
    }
    /// Bumped each time config.yaml is re-read from disk (a rotation, a
    /// setup command, the TUI editing it): open editors rebase on it.
    var configDiskGeneration = 0
    /// Detection-only findings of the last 24 hours (a rule matched but could
    /// not decide the call): not alerts, so the Alerts panel says how many
    /// there are and where to read them (GAP-0314).
    var detectionOnlyFindings24h = 0

    var updateOperationInProgress: Bool {
        updateCheckInProgress || installerState.isBusy
    }

    /// Gateway Start, Stop and Restart need a writable installation and no
    /// other owner of the gateway: automatic startup, or install.sh, which
    /// stops, swaps and restarts the gateway itself.
    var gatewayLifecycleLocked: Bool {
        !installationMutationsAllowed || gatewayStartupInProgress || installerState.isBusy
    }

    // Pulse state
    var health: HealthSnapshot = HealthSnapshot()
    var scanners: [ScannerStatus] = []
    /// Last scanner Fix failure, shown inline in the Scanners card.
    var scannerFixError: String?
    /// Scanners with a Fix currently running (double-click guard).
    private var scannerFixInFlight: Set<String> = []
    /// Located `defenseclaw` binary, cached here so the 5s pulse never
    /// spawns the subprocess-backed `which` fallback; refreshed on
    /// start/reload.
    private var probeCLIPath: String?
    /// Scanner names the augmented-PATH `which` lookup resolves (custom bin
    /// dirs the standard probe misses) — checked once, alongside probeCLIPath.
    private var shellResolvedScanners: Set<String> = []
    private var probeResolved = false

    /// One-time (per launch / per config reload) subprocess-backed lookups
    /// backing the scanner probe. Runs at the top of the first pulse, so
    /// panel-triggered pulses can't race ahead of start() and briefly show
    /// fixable scanners as "missing".
    private func resolveProbePaths(force: Bool = false, generation expectedGeneration: Int? = nil) async {
        let generation = expectedGeneration ?? installationGeneration
        guard installationSnapshotIsCurrent(generation) else { return }
        if probeResolved && !force { return }
        let locatedCLI = await cli.locateBinary()
        guard installationSnapshotIsCurrent(generation) else { return }
        var found: Set<String> = []
        for name in ScannerProbe.externalScanners where !ScannerProbe.binaryInstalled(name) {
            if await cli.locateTool(name) != nil { found.insert(name) }
            guard installationSnapshotIsCurrent(generation) else { return }
        }
        probeCLIPath = locatedCLI
        shellResolvedScanners = found
        probeResolved = true
    }
    var gatewayReachable = false
    var lastGatewayError: GatewayError?
    var config = DefenseClawConfig()
    var installDetected = true
    var aiSnapshot = AIUsageSnapshot()
    var aiFetchEverSucceeded = false
    var connectorSetupInFlight: Set<String> = []
    var connectorSetupError: String?

    // Alerts state
    var unackedAlerts: [AlertRow] = []
    /// A failed canonical alert refresh leaves the last good rows visible.
    var alertLoadError: String?
    var dismissedIDs: Set<String> = []
    var overviewEnforcementMetrics = OverviewEnforcementMetrics()
    /// Last `alerts acknowledge` failure, surfaced in the popover/panel.
    var ackError: String?
    var ackInProgress = false
    var scanInFlight = false

    // OpenShell sandboxes (/api/v1/sandbox): menu bar, Overview, Sandboxes panel.
    var sandbox = SandboxSnapshot()
    /// Last sandbox action outcome (a plain sentence), shown where it ran.
    var sandboxActionMessage: String?
    var sandboxActionFailed = false
    /// Unblock / decide keys in flight (double-click guard).
    var sandboxActionsInFlight: Set<String> = []
    @ObservationIgnored private var sandboxRefreshInProgress = false
    /// The first activity read returns the daemon's buffer; it never notifies.
    @ObservationIgnored private var sandboxActivitySynced = false

    // UI state
    var selectedPanel: PanelID = .overview
    var monitoringPaused = false
    /// Connector filter shared by Alerts/Audit/Logs/Activity ("" = All),
    /// the multi-connector equivalent of the TUI's connector-filter chip.
    var connectorFilter: String = ""
    /// Latest audit-derived per-connector stats (pulse-fed) — the fallback
    /// source for scoped metrics when /health has no row for a connector.
    var connectorStatsCache: [String: AuditStore.ConnectorStats] = [:]
    /// ALL-TIME per-connector totals (db.py connector_hook_event_stats) —
    /// the Connectors table's no-live-window fallback so CALLS doesn't
    /// freeze at the recent-window size. Empty on pre-v7 schemas.
    var connectorStatsAllTimeCache: [String: AuditStore.ConnectorStats] = [:]
    /// Last-good doctor cache from <data_dir>/doctor_cache.json (pulse-fed).
    var doctorCache: DoctorCache?
    /// The Cowork block of `defenseclaw status --json` (pulse-fed, at most every
    /// `coworkStatusInterval` seconds); nil when Cowork plays no part here or the
    /// runtime predates the block. TUI parity: overview_model.cowork_status.
    var coworkStatus: CoworkStatus?
    @ObservationIgnored private var lastCoworkStatusFetch: Date?
    /// The installation generation of the `status --json` run in flight, if any.
    @ObservationIgnored private var coworkStatusInFlight: Int?
    static let coworkStatusInterval: TimeInterval = 30
    /// The budget of one `status --json` run; a run past it is cancelled.
    static let coworkStatusTimeout: Duration = .seconds(60)
    /// Silent LLM bypass egress events in the last 5 minutes (pulse-fed).
    var silentBypassCount = 0
    /// Session-scoped "Total scans" for the Activity card (pulse-fed).
    var sessionTotalScans = 0
    /// True while a background diagnose probe is running (⇧⌘D).
    var diagnoseRunning = false
    /// Reserves installation rebinding and mutating commands during a runtime replacement.
    private(set) var runtimeUpgradeRunID: UUID?

    var alertPanelRequest: AlertPanelRequest?
    var auditPresetRequest: String?
    var logPanelRequest: LogPanelRequest?
    var commandPalettePresented = false
    var selectedSettingsTab: AppSettingsTab = .general

    // Settings (mirrored via @AppStorage in views; defaults here)
    @ObservationIgnored @AppStorage(SettingsKeys.pulseInterval) var pulseInterval: Double = 5
    @ObservationIgnored @AppStorage(SettingsKeys.backgroundInterval) var backgroundInterval: Double = 60
    @ObservationIgnored @AppStorage(SettingsKeys.notifyCritical) var notifyCritical = true
    @ObservationIgnored @AppStorage(SettingsKeys.notifyHigh) var notifyHigh = true
    @ObservationIgnored @AppStorage(SettingsKeys.notifyGatewayOffline) var notifyGatewayOffline = true
    @ObservationIgnored @AppStorage(SettingsKeys.notifySandboxEvents) var notifySandboxEvents = true
    @ObservationIgnored @AppStorage(SettingsKeys.seenAlertHighWater) var seenAlertHighWater: Double = 0

    @ObservationIgnored private var hasStarted = false
    @ObservationIgnored private let gatewayAutoStart = GatewayAutoStartCoordinator()
    @ObservationIgnored private var commandGeneration = 0
    private(set) var gatewayStartupInProgress = false
    @ObservationIgnored private var gatewayStartupRunID: UUID?
    private(set) var gatewayStartupError: String?

    private var pulseTask: Task<Void, Never>?
    private var wasReachable: Bool?
    @ObservationIgnored private var lastConfigSignature = ""

    init(
        installationContext: InstallationContext = .resolve(),
        gatewayListenerTrust: @escaping @Sendable (URL) -> Bool = { GatewayListenerTrust.isTrusted($0) }
    ) {
        self.installationContext = installationContext
        configStore = ConfigStore(context: installationContext)
        gateway = GatewayClient(
            mutationsAllowed: installationContext.permitsMutation,
            mutationDenialReason: installationContext.accessMode.reason ?? "This installation is read only.",
            listenerTrust: gatewayListenerTrust
        )
        audit = AuditStore(url: installationContext.auditDBURL)
        stream = EventStreamReader(
            url: installationContext.gatewayJSONLURL,
            gatewayLogURL: installationContext.gatewayLogURL,
            watchdogLogURL: installationContext.watchdogLogURL
        )
        let runner = CLIRunner(context: installationContext)
        cli = runner
        activity = CommandActivityStore(runner: runner)
        AppDelegate.sandboxNotificationHandler = { [weak self] action, info in
            self?.handleSandboxNotification(action: action, userInfo: info)
        }
    }

    var menuBarState: MenuBarState {
        if monitoringPaused { return .paused }
        if scanInFlight { return .scanning }
        if !gatewayReachable { return .offline }
        // Same definition as the Findings tile and Alerts badge (C/H/M/L).
        let count = unackedAlerts.filter { $0.severity > .info }.count
        if count > 0 { return .alerting(count: count) }
        let degraded = health.subsystems.contains { EntityState.classify($0.state) == .warn || EntityState.classify($0.state) == .blocked }
        if degraded || EntityState.classify(health.state) == .warn { return .degraded }
        return .healthy
    }

    // MARK: - Lifecycle

    /// Persist an app-only config source for Finder-launched sessions, where
    /// shell environment overrides are normally unavailable. Environment
    /// variables still outrank this preference in InstallationContext.
    func applyInstallationConfigOverride(_ rawPath: String) {
        guard installationContextSwitchAllowed else {
            notify(
                title: "DefenseClaw",
                body: "Wait for the active DefenseClaw operation to finish before switching installations.",
                id: "context-switch-busy-\(Date().timeIntervalSince1970)"
            )
            return
        }
        let value = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty {
            UserDefaults.standard.removeObject(forKey: InstallationContext.configPathOverrideKey)
        } else {
            UserDefaults.standard.set(value, forKey: InstallationContext.configPathOverrideKey)
        }
        Task {
            await bindSelectedInstallation()
            await pulse()
        }
    }

    /// Atomically rebind every path-owning actor. A context revision prevents
    /// an in-flight pulse against the previous audit/log actors from
    /// publishing stale results after the switch.
    private func selectedInstallationContext() -> InstallationContext {
        let selected = InstallationContext.resolve()
        guard runtimeManagedConfigPaths.contains(selected.configURL.path) else { return selected }
        return selected.reducingToInvalidReadOnly(
            "The running gateway reports a managed enterprise control plane, which conflicts with this writable installation selection."
        )
    }

    private func bindSelectedInstallation(resolved requested: InstallationContext? = nil, upgradeRunID: UUID? = nil) async {
        guard runtimeUpgradeRunID == nil || runtimeUpgradeRunID == upgradeRunID else { return }
        let initialTarget = requested ?? selectedInstallationContext()
        // A held gateway lifecycle claim keeps the runner on its installation;
        // an in-place reload (same context) does not rebind and may proceed.
        // The pulse retries a refused switch.
        guard gatewayLifecycleCommandsInFlight == 0 || initialTarget == installationContext else { return }
        if installationBindInProgress {
            // Last request wins, but every caller waits until the serialized
            // sequence is fully settled before continuing with a pulse/load.
            pendingInstallationBind = initialTarget
            await withCheckedContinuation { continuation in
                installationBindWaiters.append(continuation)
            }
            return
        }

        installationBindInProgress = true
        var target = initialTarget
        var didRebind = false
        while true {
            didRebind = await performInstallationBind(to: target) || didRebind
            guard let pending = pendingInstallationBind else { break }
            pendingInstallationBind = nil
            target = pending
        }
        installationBindInProgress = false

        if didRebind {
            updateSkydiveProcessWatch()
            NotificationCenter.default.post(name: .dcRefreshPanel, object: nil)
        }
        let waiters = installationBindWaiters
        installationBindWaiters.removeAll()
        waiters.forEach { $0.resume() }
    }

    /// Performs one serialized bind. The publicly visible context and its
    /// audit/log actors change only after the runner, config store, gateway,
    /// and parsed config all point at the same installation.
    private func performInstallationBind(to resolved: InstallationContext) async -> Bool {
        guard resolved != installationContext else {
            let generation = installationGeneration
            let cfg = await configStore.reload()
            guard generation == installationGeneration else { return false }
            let present = await configStore.installPresent
            guard generation == installationGeneration else { return false }
            await gateway.update(config: cfg)
            guard generation == installationGeneration else { return false }
            config = cfg
            installDetected = present
            return false
        }

        // The start increment invalidates work launched before the bind. The
        // completion increment invalidates any loader launched while the old
        // public actors were intentionally retained during preparation.
        installationGeneration += 1
        let generation = installationGeneration
        // A Stop confirmation asked for the previous installation must not
        // stop the gateway of the next one.
        gatewayStopConfirmationPresented = false
        skydiveProcess.stop()
        skydiveRunning = false
        await visualMonitor.stop(message: "Off")
        let pathsChanged = !resolved.hasSamePaths(as: installationContext)
        let previousAudit = audit
        let nextAudit = pathsChanged ? AuditStore(url: resolved.auditDBURL) : previousAudit
        let nextStream = pathsChanged
            ? EventStreamReader(
                url: resolved.gatewayJSONLURL,
                gatewayLogURL: resolved.gatewayLogURL,
                watchdogLogURL: resolved.watchdogLogURL
            )
            : stream

        await cli.rebind(to: resolved)
        await gateway.update(installationContext: resolved)
        await configStore.rebind(to: resolved)
        let cfg = await configStore.reload()
        let present = await configStore.installPresent
        await gateway.update(config: cfg)
        if pathsChanged {
            await previousAudit.close()
        }
        guard generation == installationGeneration else { return false }

        if pathsChanged {
            resetInstallationScopedState()
            audit = nextAudit
            stream = nextStream
        }
        installationContext = resolved
        config = cfg
        installDetected = present
        installationGeneration += 1
        return true
    }

    private func installationSnapshotIsCurrent(_ generation: Int) -> Bool {
        !installationBindInProgress && generation == installationGeneration
    }

    /// Inspection reads must stop when their installation is rebound.
    func sandboxInspectionMayRead(generation: Int) -> Bool {
        installationSnapshotIsCurrent(generation) && runtimeUpgradeRunID == nil
    }

    /// No state derived from one config/data root may survive a path switch.
    /// App preferences, navigation, self-update state, and Activity history
    /// intentionally remain process-wide.
    private func resetInstallationScopedState() {
        installedRuntimeVersion = nil
        alertLoadError = nil
        runtimeSetupCommands = nil
        runtimeDiscoveryCommands = nil
        runtimeVersionError = nil
        installerState = .idle
        firstRunDismissed = false
        firstRunSetupInProgress = false
        firstRunSetupNeedsCompletion = false
        gatewayStartupError = nil

        health = HealthSnapshot()
        scanners = []
        scannerFixError = nil
        scannerFixInFlight = []
        probeCLIPath = nil
        shellResolvedScanners = []
        probeResolved = false
        gatewayReachable = false
        lastGatewayError = nil
        config = DefenseClawConfig()
        installDetected = false
        aiSnapshot = AIUsageSnapshot()
        aiFetchEverSucceeded = false
        connectorSetupInFlight = []
        connectorSetupError = nil

        unackedAlerts = []
        dismissedIDs = []
        overviewEnforcementMetrics = OverviewEnforcementMetrics()
        ackError = nil
        scanInFlight = false
        seenAlertHighWater = 0
        sandbox = SandboxSnapshot()
        sandboxActionMessage = nil
        sandboxActionFailed = false
        sandboxActionsInFlight = []
        sandboxActivitySynced = false

        connectorFilter = ""
        connectorStatsCache = [:]
        connectorStatsAllTimeCache = [:]
        doctorCache = nil
        coworkStatus = nil
        lastCoworkStatusFetch = nil
        coworkStatusInFlight = nil
        silentBypassCount = 0
        sessionTotalScans = 0
        alertPanelRequest = nil
        auditPresetRequest = nil
        logPanelRequest = nil
        wasReachable = nil
        lastConfigSignature = ""
        enforcementInventory = [:]
        enforcementInventoryRequested = false
    }

    func start() {
        // The main window can be recreated without relaunching the app. Do not
        // restart a gateway the user stopped, or repeat authorization prompts.
        guard !hasStarted else { return }
        hasStarted = true
        Task {
            await bindSelectedInstallation()
            updateSkydiveProcessWatch()
            startPulse()
            // Gateway startup can wait for readiness; the pulse and the launch
            // checks below must not wait for it.
            Task { await ensureGatewayStarted(origin: "App Launch") }
            // Local runtime detection is independent of the throttled GitHub
            // release lookup so every launch can report the installed CLI.
            await refreshInstalledRuntimeVersion()
            // One release lookup per launch (release details are not
            // persisted); the pulse then keeps to the 6h window.
            await checkForUpdates()
        }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge, .sound]) { _, _ in }
        AppDelegate.sandboxNotificationHandler = { [weak self] action, info in
            self?.handleSandboxNotification(action: action, userInfo: info)
        }
    }

    private func gatewayStartupSnapshot() -> GatewayAutoStartSnapshot {
        // Release lookups are read-only and run in the background during setup.
        // A downloading or running install.sh owns the gateway: it stops,
        // swaps, and restarts it, so automatic startup must never race it.
        GatewayAutoStartSnapshot(
            generation: installationGeneration,
            commandGeneration: commandGeneration,
            enabled: GatewayAutoStartPreference.isEnabled(),
            permitsMutation: installationMutationsAllowed,
            configurationReady: installDetected && config.loadError.isEmpty
                && config.rosterError.isEmpty
                && selectedInstallationContext() == installationContext,
            operationInProgress: installationBindInProgress || firstRunSetupInProgress
                || installerState.isBusy
                || activity.entries.contains(where: { $0.status.isActive })
        )
    }

    /// One automatic attempt per app launch. First-run completion uses a new
    /// coordinator because an explicit setup retry is a new user action.
    /// The exact lifecycle command preserves the root-state repair and Activity.
    @discardableResult
    func ensureGatewayStarted(
        origin: String,
        runID: UUID = UUID(),
        afterSetup: Bool = false
    ) async -> GatewayAutoStartCoordinator.Outcome {
        guard !gatewayStartupInProgress else { return .skipped }
        let snapshot = gatewayStartupSnapshot()
        guard snapshot.isEligible else { return .skipped }
        gatewayStartupInProgress = true
        defer { gatewayStartupInProgress = false }
        let coordinator = afterSetup ? GatewayAutoStartCoordinator() : gatewayAutoStart
        let outcome = await coordinator.ensureStarted(
            snapshot: snapshot,
            currentSnapshot: { self.gatewayStartupSnapshot() },
            probe: {
                // A gateway an earlier app version ran as root for this home
                // answers health but must run as this account: treat it as
                // absent so the start below repairs it first (CLIRunner).
                if !GatewayRootState.rootOwnedMarkers(home: self.installationContext.homeRoot).isEmpty {
                    return .offline
                }
                do {
                    _ = try await self.gateway.health()
                    return .running
                } catch GatewayError.offline {
                    // Absence is the only safe automatic-start signal. A
                    // timeout, rejected token, or bad response can belong to
                    // an already-running process that must not be replaced.
                    guard await self.cli.locateBinary(named: "defenseclaw-gateway") != nil else {
                        if self.gatewayStartupSnapshot() == snapshot {
                            self.gatewayStartupError = "The installed gateway could not be found. Check the runtime installation in Settings → Connection."
                        }
                        return .unavailable
                    }
                    return .offline
                } catch {
                    return .unavailable
                }
            },
            start: {
                self.gatewayStartupRunID = runID
                defer { self.gatewayStartupRunID = nil }
                self.gatewayStartupError = nil
                let expectedCommandGeneration = self.commandGeneration + 1
                let result = await self.runCommand(
                    runID: runID,
                    title: "Start gateway automatically",
                    binary: "defenseclaw-gateway",
                    arguments: ["start"],
                    category: "daemon",
                    origin: origin,
                    successEffects: ["Gateway started"],
                    suggestedNextAction: "Review gateway health on Overview."
                )
                guard self.installationSnapshotIsCurrent(snapshot.generation),
                      self.selectedInstallationContext() == self.installationContext,
                      self.commandGeneration == expectedCommandGeneration else { return .skipped }
                guard result.succeeded else {
                    self.gatewayStartupError = result.cancelled
                        ? "Automatic gateway start was cancelled. Use Start Gateway in Overview when you are ready."
                        : "The gateway could not start automatically. Review the result in Activity, then use Start Gateway in Overview to retry."
                    return result.cancelled ? .cancelled : .failed
                }
                do {
                    let health = try await self.gateway.health()
                    guard self.installationSnapshotIsCurrent(snapshot.generation),
                          self.commandGeneration == expectedCommandGeneration else { return .skipped }
                    self.health = health
                    self.gatewayReachable = true
                    self.lastGatewayError = nil
                    return .started
                } catch {
                    guard self.installationSnapshotIsCurrent(snapshot.generation),
                          self.commandGeneration == expectedCommandGeneration else { return .skipped }
                    self.gatewayStartupError = "The start command completed, but gateway readiness could not be confirmed. Review Activity and refresh Overview."
                    return .failed
                }
            }
        )
        return outcome
    }

    func startPulse() {
        pulseTask?.cancel()
        pulseTask = Task { [weak self] in
            while !Task.isCancelled {
                if let self, !self.monitoringPaused {
                    await self.pulse()
                }
                let interval = self?.pulseInterval ?? 5
                try? await Task.sleep(for: .seconds(max(2, interval)))
            }
        }
    }

    func pulse() async {
        guard !installationBindInProgress, runtimeUpgradeRunID == nil else { return }
        let selected = selectedInstallationContext()
        if selected != installationContext {
            guard selected.hasSamePaths(as: installationContext)
                    || installationContextSwitchAllowed
            else { return }
            await bindSelectedInstallation(resolved: selected)
            return
        }
        let generation = installationGeneration
        let activeAudit = audit
        let activeStream = stream
        // Re-resolve config + gateway token when config.yaml/.env changed on
        // disk (token rotation, setup commands, the TUI editing config) —
        // /health is unauthenticated, so a stale token otherwise only
        // surfaces as 401s on the authed endpoints until app relaunch.
        let signature = installationContext.diskSignature
        if signature != lastConfigSignature {
            let rebound = selectedInstallationContext()
            if rebound != installationContext {
                guard rebound.hasSamePaths(as: installationContext)
                        || installationContextSwitchAllowed
                else { return }
                await bindSelectedInstallation(resolved: rebound)
                return
            }
            // tui/app.py _poll_config_once: a config.yaml the runtime cannot
            // load keeps the last valid snapshot and raises a banner naming
            // the line, rather than rendering a lenient parser's guesses.
            // The first read (launch, rebind) must not hold the health read
            // behind a CLI start, so it validates in the background.
            let firstRead = lastConfigSignature.isEmpty
            var problem: String?
            if !firstRead {
                let validation = await cli.run(arguments: ["config", "validate"], mutation: false)
                guard installationSnapshotIsCurrent(generation) else { return }
                problem = ConfigValidation.invalidConfigSummary(
                    fileName: installationContext.configURL.lastPathComponent,
                    exitCode: validation.exitCode, output: validation.output, cancelled: validation.cancelled
                )
            }
            if let problem {
                // Keep the last valid snapshot; the health and alert reads
                // below still run this pulse.
                if config.loadError != problem { config.loadError = problem }
                lastConfigSignature = signature
            } else {
                let cfg = await configStore.reload()
                guard installationSnapshotIsCurrent(generation) else { return }
                await gateway.update(config: cfg)
                guard installationSnapshotIsCurrent(generation) else { return }
                config = cfg
                lastConfigSignature = signature
                configDiskGeneration += 1
                if firstRead { validateConfigInBackground(generation: generation, signature: signature) }
            }
        }
        await resolveProbePaths(generation: generation) // no-op after the first pulse
        guard installationSnapshotIsCurrent(generation) else { return }
        do {
            var snap = try await gateway.health()
            guard installationSnapshotIsCurrent(generation) else { return }
            if installationContext.permitsMutation,
               snap.subsystems.contains(where: { $0.name == "managed" }) {
                runtimeManagedConfigPaths.insert(installationContext.configURL.path)
                await bindSelectedInstallation(resolved: selectedInstallationContext())
                return
            }
            // Enrich connector rows: mode/rule pack from config, and
            // audit-derived activity (hook connectors deliver calls
            // out-of-band, so /health counters can sit at zero).
            let stats = await activeAudit.connectorStats()
            guard installationSnapshotIsCurrent(generation) else { return }
            let allTimeStats = await activeAudit.connectorStatsAllTime()
            guard installationSnapshotIsCurrent(generation) else { return }
            let usage = try? await gateway.aiUsage()
            guard installationSnapshotIsCurrent(generation) else { return }

            for i in snap.connectors.indices {
                let name = snap.connectors[i].name
                snap.connectors[i].mode = connectorValue(config.connectorModes, for: name)
                    ?? config.guardrailMode ?? "observe"
                snap.connectors[i].rulePack = connectorValue(config.connectorRulePacks, for: name) ?? "default"
                if let s = stats.first(where: { $0.key.caseInsensitiveCompare(name) == .orderedSame })?.value {
                    if snap.connectors[i].calls == 0 { snap.connectors[i].calls = s.hookCalls }
                    if snap.connectors[i].blocks == 0 { snap.connectors[i].blocks = s.blocks }
                    snap.connectors[i].alerts = s.alerts
                    snap.connectors[i].lastActivity = s.lastActivity
                }
            }
            connectorStatsCache = stats
            connectorStatsAllTimeCache = allTimeStats
            health = snap
            if let usage {
                aiSnapshot = usage
                aiFetchEverSucceeded = true
            }
            // normalize_filter parity: a torn-down connector or a
            // single-connector roster silently falls back to All so the app
            // can never stay trapped in a filter with no chrome to clear it.
            let names = activeConnectorNames
            if !connectorFilter.isEmpty,
               names.count <= 1 || !names.contains(where: { $0.lowercased() == connectorFilter.lowercased() }) {
                connectorFilter = ""
            }
            if !gatewayReachable, wasReachable == false, notifyGatewayOffline {
                notify(title: "DefenseClaw gateway recovered",
                       body: "Gateway is reachable again on port \(config.gatewayPort).", id: "gw-recovered-\(Date().timeIntervalSince1970)")
            }
            gatewayReachable = true
            lastGatewayError = nil
            gatewayStartupError = nil
        } catch let err as GatewayError {
            guard installationSnapshotIsCurrent(generation) else { return }
            if gatewayReachable, notifyGatewayOffline, case .offline = err {
                notify(title: "DefenseClaw gateway offline",
                       body: "Lost contact with the gateway on port \(config.gatewayPort).", id: "gw-offline-\(Date().timeIntervalSince1970)")
            }
            gatewayReachable = false
            lastGatewayError = err
        } catch {
            guard installationSnapshotIsCurrent(generation) else { return }
            gatewayReachable = false
        }
        guard installationSnapshotIsCurrent(generation) else { return }
        wasReachable = gatewayReachable

        // Scanner statuses don't depend on the gateway (binaries on PATH,
        // config, .env) — refresh them even when offline so the card stays
        // useful. guardrailState falls back to the last-known subsystem.
        let guardrailState = health.subsystems.first { $0.name == "guardrail" }?.state
        // Doctor cache: keep last-good on parse failure (TUI semantics).
        doctorCache = DoctorCache.load(dataDirectory: installationContext.dataDirectory) ?? doctorCache
        refreshCoworkStatusInBackground(generation: generation)
        scanners = ScannerProbe.statuses(
            config: config,
            guardrailState: guardrailState,
            missingCredentials: (doctorCache?.isEmpty == false) ? doctorCache!.missingRequiredCredentials : nil,
            cliPath: probeCLIPath,
            shellFound: shellResolvedScanners
        )
        // A Fix error is only meaningful while a fixable row remains; once
        // the rows resolve (externally or via a later Fix), drop the banner.
        if scannerFixError != nil, !scanners.contains(where: { $0.fixSource != nil }) {
            scannerFixError = nil
        }
        // Session-scoped Total scans since the earliest connector session
        // start; all-time when no session window has ever been observed.
        let scanCount = await activeAudit.countScanResultsSince(sessionStart)
        guard installationSnapshotIsCurrent(generation) else { return }
        sessionTotalScans = scanCount

        // Prefer immutable canonical events; retain file fallback for older schemas.
        let history = await activeAudit.canonicalHistory()
        guard installationSnapshotIsCurrent(generation) else { return }
        _ = await activeStream.poll(canonicalHistory: history)
        guard installationSnapshotIsCurrent(generation) else { return }
        await refreshAlerts()
        guard installationSnapshotIsCurrent(generation) else { return }
        await refreshSandboxes()
        guard installationSnapshotIsCurrent(generation) else { return }
        await checkForUpdates() // no-op unless 6h have passed
    }

    func refreshAlerts() async {
        guard !alertRefreshInProgress, !installationBindInProgress else { return }
        alertRefreshInProgress = true
        defer { alertRefreshInProgress = false }
        let generation = installationGeneration
        let activeAudit = audit
        let activeStream = stream
        // Parity with the TUI's flat_rows: audit alert queue (severity-bearing
        // rows from list_alerts) + one row per scan block grouped by scan_id
        // from gateway.jsonl + egress rows. Nested findings stay inside their
        // block (the chips never count them).
        let queue = await activeAudit.alertQueueEvents(limit: 500)
        guard installationSnapshotIsCurrent(generation) else { return }
        let blocks = await activeStream.scanBlocks
        guard installationSnapshotIsCurrent(generation) else { return }
        let egress = await activeStream.egress
        guard installationSnapshotIsCurrent(generation) else { return }
        let hookCalls = await activeAudit.overviewHookCallCount()
        guard installationSnapshotIsCurrent(generation) else { return }
        let blockCount = await activeAudit.overviewBlockCount()
        guard installationSnapshotIsCurrent(generation) else { return }
        let detectionOnly = await activeAudit.countDetectionOnlyFindings(since: Date().addingTimeInterval(-24 * 3600))
        guard installationSnapshotIsCurrent(generation) else { return }

        // count_recent_silent_bypass: allow-decision LLM-shaped bypasses in
        // the last 300s (passthrough+looks_like_llm, or the shape branch).
        let bypassCutoff = Date().addingTimeInterval(-300)
        let nextSilentBypassCount = egress.filter {
            let decision = $0.decision.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let branch = $0.branch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return $0.timestampParsed && $0.timestamp >= bypassCutoff
                && (decision == "allow" || decision == "allowed")
                && ((branch == "passthrough" && $0.looksLikeLLM) || branch == "shape")
        }.count

        var canonicalRows: [AuditEvent]?
        if installedRuntimeVersion?.hasPrefix("1.") == true {
            let result = await cli.run(arguments: ["alerts", "--json", "--limit", "500"], mutation: false)
            guard installationSnapshotIsCurrent(generation) else { return }
            guard result.succeeded, let parsed = RuntimeV1Alerts.parse(result.output) else {
                alertLoadError = "The runtime alert list could not be refreshed. Previously loaded alerts may be stale; retry Refresh or review runtime diagnostics."
                return
            }
            canonicalRows = parsed
        }
        alertLoadError = nil
        var rows: [AlertRow] = queue.map { .audit($0) }
        rows += blocks.map { .scan($0) }
        rows += egress.suffix(100).filter {
            let decision = $0.decision.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return (decision != "allow" && decision != "allowed") || $0.looksLikeLLM
        }.map { .egress($0) }
        if let canonicalRows { rows = canonicalRows.map { .audit($0) } }
        rows.sort { $0.timestamp > $1.timestamp }

        let fresh = rows.filter { !dismissedIDs.contains($0.id) }

        // Determine notifications before the single publication block below.
        let highWater = Date(timeIntervalSince1970: seenAlertHighWater)
        var newest = highWater
        var rowsToNotify: [AlertRow] = []
        for row in fresh where row.timestamp > highWater {
            newest = max(newest, row.timestamp)
            let wantNotify = (row.severity == .critical && notifyCritical) || (row.severity == .high && notifyHigh)
            if wantNotify { rowsToNotify.append(row) }
        }
        // Gather every count before publishing so Overview, the sidebar, Alerts,
        // and the menu bar advance as one coherent security snapshot.
        let nextMetrics = OverviewEnforcementMetrics(
            hookCalls: hookCalls,
            blocks: blockCount,
            findings: fresh.filter { $0.severity > .info }.count,
            updatedAt: Date()
        )

        guard installationSnapshotIsCurrent(generation) else { return }
        silentBypassCount = nextSilentBypassCount
        for row in rowsToNotify {
            notify(
                title: "\(row.severity.rawValue): \(row.action)",
                body: "Target: \(row.target)", // target + severity only — never payload contents
                id: row.id
            )
        }
        if newest > highWater { seenAlertHighWater = newest.timeIntervalSince1970 }
        // Publish only on real row changes so Table does not re-diff mid-gesture.
        // These adjacent assignments contain no suspension point, preventing a
        // frame where the badge and the detailed alert list disagree.
        if fresh != unackedAlerts {
            unackedAlerts = fresh
        }
        if detectionOnly != detectionOnlyFindings24h { detectionOnlyFindings24h = detectionOnly }
        overviewEnforcementMetrics = nextMetrics
    }

    // MARK: - Actions

    @discardableResult
    func runCommand(
        runID: UUID = UUID(),
        title: String,
        binary: String = "defenseclaw",
        arguments: [String],
        standardInput: String? = nil,
        environment: [String: String] = [:],
        mutation: Bool = true,
        category: String = "other",
        origin: String,
        successEffects: [String] = [],
        suggestedNextAction: String = "",
        refreshOnSuccess: Bool = false,
        outputSummary: ((CLIResult) -> String)? = nil,
        gatewayLifecycleClaimed: Bool = false
    ) async -> CLIResult {
        if let upgradeID = runtimeUpgradeRunID, upgradeID != runID, mutation {
            return CLIResult(exitCode: 75, output: "A runtime upgrade is in progress. Wait for it to finish before making other changes.", refusedBeforeStart: true)
        }
        guard !(mutation && installationBindInProgress) else {
            return CLIResult(
                exitCode: 75,
                output: "Operation refused by the Mac app: wait for the installation switch to finish.",
                refusedBeforeStart: true
            )
        }
        let gatewayLifecycle = binary == "defenseclaw-gateway"
            && arguments.first.map { CLIRunner.gatewayLifecycleActions.contains($0) } == true
        if let startupRunID = gatewayStartupRunID, startupRunID != runID, gatewayLifecycle {
            return CLIResult(
                exitCode: 75,
                output: "Automatic gateway startup is still running. Wait for its result or cancel it in Activity before starting, stopping, or restarting the gateway.",
                refusedBeforeStart: true
            )
        }
        // A lifecycle command that arrives without a claim (not through
        // runGatewayLifecycle) takes one here, before its first suspension.
        let claimedHere = gatewayLifecycle && !gatewayLifecycleClaimed
        if claimedHere, let refusal = claimGatewayLifecycle() {
            return CLIResult(exitCode: 75, output: "Operation refused by the Mac app: \(refusal)", refusedBeforeStart: true)
        }
        defer { if claimedHere { releaseGatewayLifecycle() } }
        // Any user mutation during the startup probe supersedes that probe,
        // including an explicit Stop that finishes before the probe returns.
        if mutation { commandGeneration += 1 }
        // `keys set` secrets: use the runtime's documented stdin flag when the
        // installed runtime accepts it (see SecretStandardInputTransport).
        let arguments = SecretStandardInputTransport.arguments(
            arguments, binary: binary, standardInput: standardInput, runtimeVersion: installedRuntimeVersion
        )
        let result = await activity.run(
            id: runID,
            title: title,
            binary: binary,
            arguments: arguments,
            standardInput: standardInput,
            environment: environment,
            mutation: mutation,
            category: category,
            origin: origin,
            successEffects: successEffects,
            suggestedNextAction: suggestedNextAction,
            outputSummary: outputSummary
        )
        if result.succeeded, refreshOnSuccess {
            NotificationCenter.default.post(name: .dcRefreshPanel, object: nil)
            reloadConfig()
        }
        return result
    }

    /// Register a discovered hook connector without replacing existing peers.
    /// Proxy connectors need their full scanner/proxy wizard, so those route to
    /// Setup instead of attempting a lossy one-click configuration.
    func configureDetectedConnector(_ name: String) {
        let normalized = ConnectorOnboarding.normalizedConnector(name)
        guard TUIWizards.hookConnectors.contains(normalized) else {
            selectedPanel = .setup
            return
        }
        guard installationMutationsAllowed, !installationBindInProgress else { return }
        guard connectorSetupInFlight.insert(normalized).inserted else { return }
        let generation = installationGeneration
        connectorSetupError = nil
        Task {
            defer { connectorSetupInFlight.remove(normalized) }
            let commandName = ConnectorOnboarding.setupCommandName(normalized)
            let result = await runCommand(
                title: "Add \(friendlyConnectorName(normalized)) connector",
                arguments: ["setup", commandName, "--yes", "--mode", "observe"],
                category: "setup",
                origin: "Overview",
                successEffects: [
                    "\(friendlyConnectorName(normalized)) added to connector roster",
                    "Gateway restarted to wire \(friendlyConnectorName(normalized)) hooks",
                ],
                suggestedNextAction: "Resume the agent so it emits a fresh hook event."
            )
            guard installationSnapshotIsCurrent(generation) else { return }
            if result.succeeded {
                let updated = await configStore.reload()
                guard installationSnapshotIsCurrent(generation) else { return }
                await gateway.update(config: updated)
                guard installationSnapshotIsCurrent(generation) else { return }
                config = updated
                await pulse()
            } else {
                let detail = result.output
                    .split(separator: "\n")
                    .last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
                    .map(String.init) ?? "exit \(result.exitCode)"
                connectorSetupError = "Could not add \(friendlyConnectorName(normalized)): \(detail)"
            }
        }
    }

    func isConnectorSetupInFlight(_ name: String) -> Bool {
        connectorSetupInFlight.contains(ConnectorOnboarding.normalizedConnector(name))
    }

    /// Runtime 0.8.9 keeps severity selectors and confirms broad mutations
    /// interactively. The invocation helper supplies that confirmation over
    /// stdin while remaining compatible with older runtimes that ignore it.
    /// Audit rows drop from the queue via the acknowledgement projection;
    /// synthetic stream rows remain a local hide because they have no protected
    /// audit disposition.
    func acknowledge(_ rows: [AlertRow]) async {
        guard !rows.isEmpty, !ackInProgress else { return }
        ackInProgress = true
        defer { ackInProgress = false }

        ackError = nil
        var severities = Set<Severity>()
        var localRows: [AlertRow] = []
        for row in rows {
            if case .audit = row {
                severities.insert(row.severity)
            } else {
                localRows.append(row)
            }
        }
        var failures: [String] = []
        for severity in severities.sorted(by: >) {
            let invocation = AlertDispositionCommand.acknowledge(severity: severity.rawValue)
            let result = await runCommand(
                title: "Acknowledge \(severity.rawValue) alerts",
                arguments: invocation.arguments,
                standardInput: invocation.standardInput,
                category: "alerts",
                origin: "Alerts",
                successEffects: ["\(severity.rawValue) alerts acknowledged"]
            )
            if !result.succeeded {
                let detail = result.output
                    .split(separator: "\n")
                    .last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
                    .map { String($0.prefix(120)) }
                failures.append(
                    "\(severity.rawValue) failed (exit \(result.exitCode))"
                        + (detail.map { ": \($0)" } ?? "")
                )
            }
        }
        if failures.isEmpty {
            for row in localRows { dismissedIDs.insert(row.id) }
        } else {
            ackError = "alerts acknowledge " + failures.joined(separator: "; ")
        }
        await refreshAlerts()
    }

    /// Severity-wide dismissal with the same cross-runtime confirmation bridge.
    func dismissViaCLI(severity: Severity?) async {
        ackError = nil
        let invocation = AlertDispositionCommand.dismiss(severity: severity?.rawValue)
        let result = await runCommand(
            title: "Dismiss alerts",
            arguments: invocation.arguments,
            standardInput: invocation.standardInput,
            category: "alerts",
            origin: "Alerts",
            successEffects: ["Alert queue updated"]
        )
        if !result.succeeded {
            ackError = "alerts dismiss \(severity?.rawValue ?? "all") failed (exit \(result.exitCode))"
        }
        await refreshAlerts()
    }

    func dismiss(_ rows: [AlertRow]) {
        for row in rows { dismissedIDs.insert(row.id) }
        unackedAlerts.removeAll { row in rows.contains { $0.id == row.id } }
    }

    // MARK: - OpenShell sandboxes

    /// Whether the sandbox API is worth polling: sandboxes are on in
    /// config.yaml or at the daemon, or the operator is looking at them.
    private var sandboxesWatched: Bool {
        config.raw["sandbox.enabled"]?.bool == true || sandbox.status.enabled || selectedPanel == .sandboxes
    }

    /// Refresh status, sandboxes, asks and new activity (pulse-driven). A
    /// failed refresh keeps the last good snapshot: an empty list during a
    /// daemon restart would read as "no sandboxes", not as a lost connection.
    func refreshSandboxes() async {
        guard !sandboxRefreshInProgress, !installationBindInProgress, sandboxesWatched else { return }
        guard gatewayReachable else {
            // Say so, rather than "Loading…" forever or the last snapshot
            // (with live buttons) as if it were current.
            var next = sandbox
            next.markUnreachable(lastGatewayError.map { SandboxDecoding.message(for: $0) } ?? "")
            if next.error != sandbox.error { sandbox = next }
            return
        }
        sandboxRefreshInProgress = true
        defer { sandboxRefreshInProgress = false }
        let generation = installationGeneration
        let status: SandboxStatus
        do {
            status = try await gateway.sandboxStatus()
        } catch {
            guard installationSnapshotIsCurrent(generation) else { return }
            sandbox.error = SandboxDecoding.message(for: error)
            return
        }
        var rows: [SandboxRow]? = status.enabled ? nil : []
        var asks: [SandboxAsk]? = status.enabled ? nil : []
        var events: [SandboxActivity] = []
        var listError = ""
        var feedStartedOver = false
        if status.enabled {
            do { rows = try await gateway.sandboxes() } catch { listError = SandboxDecoding.message(for: error) }
            do { asks = try await gateway.sandboxApprovals() } catch {
                if listError.isEmpty { listError = SandboxDecoding.message(for: error) }
            }
            // Read from one event early: a restarted daemon numbers its
            // events from one again, which resuming after the old number
            // would skip (resumePointLost).
            do {
                events = try await gateway.sandboxActivity(since: max(0, sandbox.lastSeq - 1))
                if sandbox.resumePointLost(events) {
                    feedStartedOver = true
                    events = try await gateway.sandboxActivity(since: 0)
                }
            } catch {
                events = []
            }
        }
        guard installationSnapshotIsCurrent(generation) else { return }
        var next = sandbox
        if feedStartedOver {
            // The new daemon's buffer is read as at start: no notifications.
            next.restartFeed()
            sandboxActivitySynced = false
        }
        next.apply(status: status, sandboxes: rows, asks: asks)
        if !listError.isEmpty { next.error = listError }
        let notes = next.merge(events: events, notify: sandboxActivitySynced)
        if status.enabled { sandboxActivitySynced = true }
        sandbox = next
        guard notifySandboxEvents else { return }
        for note in notes { postSandboxNotification(note) }
    }

    /// Unblock a destination for one sandbox (or, with `always`, every sandbox).
    func unblockSandboxDestination(host: String, sandbox name: String, always: Bool) async {
        let key = "unblock|\(always ? "*" : name)|\(host)"
        await runSandboxAction(key: key) {
            let message = try await self.gateway.unblockSandboxEgress(
                host: host, sandbox: always ? "" : name, always: always
            )
            // The daemon's egress.unblocked event says the same; do not wait for it.
            self.sandbox.markUnblocked(sandbox: name, host: host, always: always)
            return message
        }
    }

    /// Approve (once or always) or reject a rare ask.
    func decideSandboxAsk(_ ask: SandboxAsk, approve: Bool, always: Bool = false) async {
        await runSandboxAction(key: "ask|\(ask.id)") {
            let message = try await self.gateway.decideSandboxApproval(id: ask.id, approve: approve, always: always)
            self.sandbox.asks.removeAll { $0.id == ask.id }
            return message
        }
    }

    func sandboxActionInFlight(_ key: String) -> Bool { sandboxActionsInFlight.contains(key) }

    /// Sandbox buttons act on what the daemon says now: not on a read-only
    /// installation, nor on the last good snapshot while the daemon is down.
    var sandboxActionsAvailable: Bool { installationMutationsAllowed && gatewayReachable }

    private func runSandboxAction(key: String, _ body: @escaping () async throws -> String) async {
        guard installationMutationsAllowed else {
            sandboxActionMessage = installationReadOnlyReason ?? "This installation is read only."
            sandboxActionFailed = true
            return
        }
        guard !sandboxActionsInFlight.contains(key) else { return }
        sandboxActionsInFlight.insert(key)
        defer { sandboxActionsInFlight.remove(key) }
        let generation = installationGeneration
        do {
            let message = try await body()
            guard installationSnapshotIsCurrent(generation) else { return }
            sandboxActionMessage = message
            sandboxActionFailed = false
        } catch {
            guard installationSnapshotIsCurrent(generation) else { return }
            sandboxActionMessage = SandboxDecoding.message(for: error)
            sandboxActionFailed = true
        }
        await refreshSandboxes()
    }

    private func postSandboxNotification(_ note: SandboxNotification) {
        let content = UNMutableNotificationContent()
        content.title = note.title
        content.body = note.body // destination and sandbox only, never request content
        content.sound = .default
        content.categoryIdentifier = note.kind == .blocked
            ? AppDelegate.sandboxBlockedCategory : AppDelegate.sandboxReviewCategory
        content.userInfo = ["kind": note.kind.rawValue, "sandbox": note.sandbox, "host": note.host,
                            "approvalID": note.approvalID]
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: note.id, content: content, trigger: nil))
    }

    /// A notification button: Unblock lifts the block for that sandbox; every
    /// other response opens the Sandboxes panel.
    func handleSandboxNotification(action: String, userInfo: [AnyHashable: Any]) {
        let host = (userInfo["host"] as? String) ?? ""
        let name = (userInfo["sandbox"] as? String) ?? ""
        if action == AppDelegate.sandboxUnblockAction, !host.isEmpty, !name.isEmpty {
            Task { await unblockSandboxDestination(host: host, sandbox: name, always: false) }
            return
        }
        openSandboxes()
        AppDelegate.openMainWindow()
    }

    func openSandboxes() {
        selectedPanel = .sandboxes
    }

    // MARK: - Panel deep links

    func openAlerts(filter: AlertPanelRequest) {
        alertPanelRequest = filter
        selectedPanel = .alerts
    }

    func consumeAlertPanelRequest() -> AlertPanelRequest? {
        defer { alertPanelRequest = nil }
        return alertPanelRequest
    }

    func openAudit(preset: String) {
        auditPresetRequest = preset
        selectedPanel = .audit
    }

    func consumeAuditPresetRequest() -> String? {
        defer { auditPresetRequest = nil }
        return auditPresetRequest
    }

    func openLogs(_ request: LogPanelRequest) {
        logPanelRequest = request
        selectedPanel = .logs
    }

    func consumeLogPanelRequest() -> LogPanelRequest? {
        defer { logPanelRequest = nil }
        return logPanelRequest
    }

    // MARK: - Install / update

    /// Check GitHub for the latest release once per launch, so a previous
    /// process's throttle cannot hide an update prompt, then every 6h from the
    /// pulse. The app and the runtime share one release, so one lookup covers
    /// both.
    func checkForUpdates(force: Bool = false) async {
        guard !updateOperationInProgress else { return }
        guard force || !releaseCheckedThisLaunch
                || Date().timeIntervalSince1970 - lastUpdateCheckTime > 6 * 3600 else { return }
        releaseCheckedThisLaunch = true
        lastUpdateCheckTime = Date().timeIntervalSince1970
        updateCheckInProgress = true
        defer { updateCheckInProgress = false }

        await refreshInstalledRuntimeVersion()
        // A nil release means the check FAILED (offline, API rate limit) —
        // keep any previously known release rather than clearing it.
        guard let release = await updater.latestRelease() else {
            lastCheckFailed = true
            // Try again in about 15 minutes rather than waiting out the 6h.
            lastUpdateCheckTime = Date().timeIntervalSince1970 - 6 * 3600 + 15 * 60
            return
        }
        lastCheckFailed = false
        if release != latestRelease { updateBannerDismissed = false }
        latestRelease = release
    }

    /// A source install disables the app's Install / Update actions.
    func refreshSourceRuntimeMarker() {
        sourceRuntimeMarker = UpdateChecker.sourceRuntimeMarker(
            home: FileManager.default.homeDirectoryForCurrentUser.path
        )
    }

    /// Detect the locally installed CLI without contacting GitHub. Settings
    /// calls this when opened, and startup calls it even when release checks
    /// are still inside their persisted throttle window.
    func refreshInstalledRuntimeVersion() async {
        guard !runtimeVersionCheckInProgress, !installationBindInProgress else { return }
        let generation = installationGeneration
        runtimeVersionCheckInProgress = true
        defer { runtimeVersionCheckInProgress = false }

        refreshSourceRuntimeMarker()
        let locatedBinary = await cli.locateBinary()
        guard installationSnapshotIsCurrent(generation) else { return }
        guard locatedBinary != nil else {
            installedRuntimeVersion = nil
            runtimeSetupCommands = nil
            runtimeDiscoveryCommands = nil
            runtimeVersionError = "DefenseClaw CLI not found. Set its path in Connection."
            return
        }

        let result = await cli.run(arguments: ["--version"], mutation: false)
        guard installationSnapshotIsCurrent(generation) else { return }
        if result.succeeded, let version = UpdateChecker.parseVersion(result.output) {
            installedRuntimeVersion = version
            let setupHelp = await cli.run(arguments: ["setup", "--help"], mutation: false)
            guard installationSnapshotIsCurrent(generation) else { return }
            runtimeSetupCommands = setupHelp.succeeded
                ? CommandRegistry.setupCommands(from: setupHelp.output)
                : nil
            let runtimeHelp = await cli.run(arguments: ["agent", "discovery", "runtime", "--help"], mutation: false)
            guard installationSnapshotIsCurrent(generation) else { return }
            runtimeDiscoveryCommands = runtimeHelp.succeeded
                ? CommandRegistry.setupCommands(from: runtimeHelp.output) : nil
            runtimeVersionError = nil
        } else {
            installedRuntimeVersion = nil
            runtimeSetupCommands = nil
            runtimeDiscoveryCommands = nil
            runtimeVersionError = result.succeeded
                ? "Could not read the installed runtime version."
                : "Runtime version check failed (exit \(result.exitCode))."
        }
    }

    /// Download `version`'s install.sh, verify it against that release's
    /// checksums.txt, and run it through the activity store. install.sh owns
    /// the whole transaction — the runtime and this app bundle, with automatic
    /// rollback — so the app only picks the version (its own on first run, the
    /// latest release to update) and relaunches when the bundle changed.
    func runReleaseInstaller(version: String) async {
        guard !installerState.isBusy else { return }
        guard installationMutationsAllowed, !installationBindInProgress else {
            installerState = .failed(
                version: version,
                detail: installationReadOnlyReason ?? "This installation is read only."
            )
            return
        }
        guard !gatewayStartupInProgress, gatewayLifecycleCommandsInFlight == 0,
              !activity.entries.contains(where: { $0.status.isActive }) else {
            installerState = .failed(
                version: version,
                detail: "Wait for the running DefenseClaw commands to finish, then try again."
            )
            return
        }
        refreshSourceRuntimeMarker()
        if let notice = sourceRuntimeNotice {
            installerState = .failed(version: version, detail: notice)
            return
        }
        let appPath = Bundle.main.bundlePath
        // Only another version replaces the app; this version installs the runtime alone.
        guard version == UpdateChecker.currentVersion || UpdateChecker.canReplaceBundle(atPath: appPath) else {
            installerState = .failed(
                version: version,
                detail: "DefenseClaw can't replace itself at \(appPath): this account can't write the app or its folder. Update it from the DMG, or move it to a folder you can write to and reopen it from there."
            )
            return
        }

        installerState = .downloading(version: version)
        let installer: URL
        let signatureVerified: Bool
        do {
            (installer, signatureVerified) = try await updater.fetchInstaller(version: version)
        } catch {
            installerState = .failed(version: version, detail: error.localizedDescription)
            return
        }
        if !signatureVerified {
            notify(
                title: "DefenseClaw \(version): signature not checked",
                body: "cosign 2.0 or later is not installed, so the release signature was not verified. The download was checked against the release's SHA-256 checksums.",
                id: "installer-unsigned-\(Date().timeIntervalSince1970)"
            )
        }

        installerState = .running(version: version)
        let result = await runCommand(
            title: "Install DefenseClaw \(version)",
            binary: "/bin/bash",
            arguments: [installer.path, "--yes"],
            environment: [
                "DEFENSECLAW_APP_PATH": appPath,
                "DEFENSECLAW_INSTALL_CALLER": "app",
            ],
            category: "setup",
            origin: "Installer",
            successEffects: ["DefenseClaw \(version) installed"],
            suggestedNextAction: installDetected ? "" : "Run Initialize DefenseClaw to create the configuration."
        )
        try? FileManager.default.removeItem(at: installer.deletingLastPathComponent())
        installerState = .finished(
            version: version,
            exitCode: result.exitCode,
            cancelled: result.cancelled,
            output: result.output
        )
        switch installerState {
        case .installed:
            break
        case .needsAttention(_, let detail):
            // The surface that started the run may disappear once the
            // versions match, so the warning also goes to a notification.
            notify(
                title: "DefenseClaw \(version) installed; a connector needs attention",
                body: detail,
                id: "installer-attention-\(Date().timeIntervalSince1970)"
            )
        default:
            return
        }

        await refreshInstalledRuntimeVersion()
        reloadConfig()
        // install.sh swapped the bundle under this process: restart into it.
        // A connector warning stays on screen until the user restarts.
        guard let onDisk = UpdateChecker.bundleShortVersion(atPath: appPath),
              onDisk != UpdateChecker.currentVersion else { return }
        relaunchPending = true
        if case .installed = installerState { relaunch() }
    }

    /// Restart into the bundle install.sh put in place.
    func relaunch() {
        do {
            try UpdateChecker.relaunchAfterExit(bundlePath: Bundle.main.bundlePath)
        } catch {
            notify(
                title: "DefenseClaw",
                body: "Quit and reopen DefenseClaw to finish updating: \(error.localizedDescription)",
                id: "relaunch-\(Date().timeIntervalSince1970)"
            )
            return
        }
        NSApp.terminate(nil)
    }

    // MARK: - Services card (Overview hero, parity with the TUI SERVICES panel)

    /// The nine SERVICES rows mirrored from the TUI's `service_cards()`, in the
    /// same order: each carries a runtime state (from /health) and a one-line
    /// detail sourced from the matching subsystem's details and/or config.
    var services: [ServiceStatus] {
        let running = Set(["running", "active", "enabled"])

        // Agent: roll the per-connector states into one aggregate, the way an
        // operator reads the CONNECTORS table — running only when all are up,
        // degraded when some are, disabled when every one is down/absent.
        let connStates = health.connectors.map { $0.state.lowercased() }
        let up = connStates.filter { running.contains($0) }.count
        let roster = config.connectors
        let disabledN = roster.filter { connectorIsDisabled($0) }.count
        let rosterTotal = roster.count
        let enabledTotal = max(rosterTotal - disabledN, 0)
        let multiConnector = rosterTotal > 1

        let agentState: String = {
            // TUI: health None → "unknown" unconditionally.
            guard gatewayReachable else { return "unknown" }
            guard multiConnector else {
                // Single-connector: the primary connector's live state.
                return health.primaryConnector?.state.nonEmpty ?? "unknown"
            }
            guard !connStates.isEmpty else {
                // No live rows: every rostered connector killed → disabled;
                // else a pre-connectors[] gateway falls back to the singular
                // primary connector's state.
                if rosterTotal > 0, disabledN == rosterTotal { return "disabled" }
                return health.primaryConnector?.state.nonEmpty ?? "unknown"
            }
            if up == connStates.count { return "running" }
            if up > 0 { return "degraded" }
            return connStates.first ?? "unknown"
        }()
        let agentDetail: String = {
            guard multiConnector else {
                // Single-connector: friendly name + live counters, or the
                // configured-but-not-connected hint (TUI agent_detail).
                let configured = (config.connectorMode ?? config.connectorName ?? "")
                guard let primary = health.primaryConnector else {
                    return configured.isEmpty ? "" : "\(friendlyConnectorName(configured)) (configured, not connected)"
                }
                var parts = [friendlyConnectorName(primary.name)]
                if !primary.toolInspectionMode.isEmpty { parts.append(primary.toolInspectionMode) }
                if primary.requests > 0 { parts.append("\(primary.requests) req") }
                if primary.toolBlocks > 0 { parts.append("\(primary.toolBlocks) tool blocks") }
                if primary.subprocessBlocks > 0 { parts.append("\(primary.subprocessBlocks) subprocess blocks") }
                return parts.joined(separator: " - ")
            }
            if disabledN == 0 {
                if connStates.isEmpty { return "\(rosterTotal) connectors configured" }
                if up == rosterTotal { return "\(rosterTotal) connectors active" }
                return "\(up)/\(rosterTotal) connectors running"
            }
            // One or more kill switches: report the disabled count separately.
            let suffix = " · \(disabledN) disabled"
            if enabledTotal == 0 { return "0 active\(suffix)" }
            if !connStates.isEmpty, up < enabledTotal { return "\(up)/\(enabledTotal) running\(suffix)" }
            return "\(enabledTotal) active\(suffix)"
        }()

        func sub(_ key: String) -> HealthSnapshot.Subsystem? { health.subsystem(key) }
        func state(_ key: String, default def: String = "disabled") -> String {
            sub(key)?.state ?? def
        }

        // Gateway: standalone-mode summary when disabled, else uptime.
        let gatewayDetail: String = {
            let g = sub("gateway")
            if (g?.state.lowercased() ?? "") == "disabled", let summary = g?.details["summary"], !summary.isEmpty {
                return summary
            }
            let secs = health.uptimeMs / 1000
            guard secs > 0 else { return "" }
            let h = secs / 3600, m = (secs % 3600) / 60
            return h > 0 ? "up \(h)h \(m)m" : "up \(m)m"
        }()

        // Watchdog: "N skill dirs, M plugin dirs".
        let watchdogDetail: String = {
            guard let d = sub("watcher")?.details else { return "" }
            var parts: [String] = []
            if let s = d["skill_dirs"] { parts.append("\(s) skill dirs") }
            if let p = d["plugin_dirs"] { parts.append("\(p) plugin dirs") }
            return parts.joined(separator: ", ")
        }()

        // Guardrail: from config (mode, port, rule pack) — only when enabled.
        let guardrailDetail: String = {
            guard config.guardrailEnabled else { return "" }
            var parts: [String] = []
            if let m = config.guardrailMode, !m.isEmpty { parts.append(m) }
            // Hook checks the rules decided without a judge verdict, then the
            // judge's state, right after the mode (TUI guardrail_detail).
            let judge = sub("guardrail")?.details ?? [:]
            if let fallbacks = judge["judge_fallbacks"].flatMap({ Int($0) }), fallbacks > 0 { parts.append("fallbacks \(fallbacks)") }
            if let judgeState = judge["judge_state"], ["failing", "degraded"].contains(judgeState) {
                parts.append("judge \(judgeState): \(judge["judge_failed_calls"] ?? "0")/\(judge["judge_recent_calls"] ?? "0") calls failed")
            }
            if let p = config.guardrailPort { parts.append("port \(p)") }
            if !config.guardrailRulePack.isEmpty { parts.append(config.guardrailRulePack) }
            return parts.joined(separator: ", ")
        }()

        // AI Discovery: "N active, M new, mode".
        let aiDetail: String = {
            guard let d = sub("ai_discovery")?.details else { return "" }
            var parts: [String] = []
            if let a = d["active_signals"] { parts.append("\(a) active") }
            if let n = d["new_signals"] { parts.append("\(n) new") }
            if let mode = d["mode"], !mode.isEmpty { parts.append(mode) }
            return parts.joined(separator: ", ")
        }()

        return [
            ServiceStatus(key: "gateway", name: "Gateway", state: state("gateway"), detail: gatewayDetail),
            ServiceStatus(key: "agent", name: "Agent", state: agentState, detail: agentDetail),
            ServiceStatus(key: "watchdog", name: "Watchdog", state: state("watcher"), detail: watchdogDetail),
            ServiceStatus(key: "guardrail", name: "Guardrail", state: state("guardrail"), detail: guardrailDetail),
            ServiceStatus(key: "api", name: "API", state: state("api"), detail: sub("api")?.details["addr"] ?? ""),
            // Deliberate Mac extra: the TUI leaves the Sinks detail empty,
            // but the /health summary ("1 of 1 enabled") is worth showing.
            ServiceStatus(key: "sinks", name: "Sinks", state: state("sinks"),
                          detail: sub("sinks")?.details["summary"] ?? ""),
            ServiceStatus(key: "telemetry", name: "Telemetry", state: state("telemetry"),
                          detail: health.telemetryDetail),
            ServiceStatus(key: "ai_discovery", name: "AI Discovery", state: state("ai_discovery"), detail: aiDetail),
            ServiceStatus(key: "sandbox", name: "Sandbox", state: state("sandbox"), detail: ""),
        ]
    }

    // MARK: - Command-output chrome (TUI Y / Ctrl+S / Shift+D)

    /// The TUI's Y yank: copy the LAST command's output body (no header) to
    /// the clipboard, with the two warn cases surfaced as notifications.
    func copyLastCommandOutput() {
        guard let entry = activity.entries.first else {
            notify(title: "DefenseClaw", body: "No command output to copy yet.", id: "yank-\(Date().timeIntervalSince1970)")
            return
        }
        let body = entry.output.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else {
            notify(title: "DefenseClaw", body: "Last command produced no output.", id: "yank-\(Date().timeIntervalSince1970)")
            return
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(entry.output, forType: .string)
        notify(title: "DefenseClaw", body: "Copied last output to clipboard.", id: "yank-\(Date().timeIntervalSince1970)")
    }

    /// The TUI's Ctrl+S: write the last command's output (with the run-header
    /// preamble) to <data_dir>/last-run.log with mode 0600 from creation.
    func exportLastCommandOutput() {
        guard let entry = activity.entries.first else {
            notify(title: "DefenseClaw", body: "No command output to save yet.", id: "export-\(Date().timeIntervalSince1970)")
            return
        }
        let iso = ISO8601DateFormatter()
        let header = """
        # \(entry.command)
        # \(entry.statusLabel.lowercased())
        # started \(iso.string(from: entry.startedAt))
        # saved   \(iso.string(from: Date()))

        """
        guard installationMutationsAllowed else {
            notify(
                title: "DefenseClaw",
                body: installationReadOnlyReason ?? "This installation is read only.",
                id: "export-denied-\(Date().timeIntervalSince1970)"
            )
            return
        }
        let target = installationContext.dataDirectory.appendingPathComponent("last-run.log")
        do {
            try SecureFileWriter.write(header + entry.output + "\n", to: target)
            notify(title: "DefenseClaw", body: "Wrote last-run.log → \(target.path)", id: "export-\(Date().timeIntervalSince1970)")
        } catch {
            notify(title: "DefenseClaw", body: "Save failed: \(error.localizedDescription)", id: "export-\(Date().timeIntervalSince1970)")
        }
    }

    /// The TUI's Shift+D background diagnose: run `defenseclaw doctor`
    /// silently (no panel switch, no Activity entry), report a one-line
    /// summary, and reload the doctor cache it rewrites.
    func runBackgroundDiagnose() {
        guard !diagnoseRunning, !installationBindInProgress else {
            notify(title: "DefenseClaw", body: "Diagnose already running — waiting for the current probe to finish.",
                   id: "diag-\(Date().timeIntervalSince1970)")
            return
        }
        let generation = installationGeneration
        let dataDirectory = installationContext.dataDirectory
        diagnoseRunning = true
        notify(title: "DefenseClaw", body: "Running defenseclaw doctor…", id: "diag-start-\(Date().timeIntervalSince1970)")
        Task {
            // TUI: 60s budget, then kill the probe.
            let runID = UUID()
            let watchdog = Task {
                try? await Task.sleep(for: .seconds(60))
                if !Task.isCancelled { await cli.cancel(runID: runID) }
            }
            let result = await cli.run(arguments: ["doctor"], mutation: true, runID: runID)
            watchdog.cancel()
            diagnoseRunning = false
            guard installationSnapshotIsCurrent(generation) else { return }
            doctorCache = DoctorCache.load(dataDirectory: dataDirectory) ?? doctorCache
            let lines = result.output.split(separator: "\n").map(String.init).filter { !$0.isEmpty }
            let summary = Self.diagnoseSummaryLine(lines)
            if result.succeeded {
                notify(title: "Doctor OK", body: summary.isEmpty ? "All checks completed." : summary,
                       id: "diag-ok-\(Date().timeIntervalSince1970)")
            } else {
                notify(title: "Doctor exit \(result.exitCode)", body: lines.last ?? "",
                       id: "diag-fail-\(Date().timeIntervalSince1970)")
            }
        }
    }

    /// TUI _diagnose_summary_line: prefer a "summary" line, then known result
    /// needles scanned in reverse, then the first line.
    private static func diagnoseSummaryLine(_ lines: [String]) -> String {
        func trimmed(_ line: String) -> String {
            line.trimmingCharacters(in: CharacterSet(charactersIn: ": -=")).trimmingCharacters(in: .whitespaces)
        }
        if let summary = lines.last(where: { $0.lowercased().contains("summary") }) {
            return trimmed(summary)
        }
        for needle in ["checks passed", "issues detected", "issue(s)", "failures", "errors", "ok"] {
            if let hit = lines.reversed().first(where: { $0.lowercased().contains(needle) }) {
                return trimmed(hit)
            }
        }
        return lines.first.map(trimmed) ?? ""
    }

    // MARK: - Attention notices (TUI build_notices, emission order = display order)

    /// Earliest connector session start from /health connectors[].since —
    /// nil means no live session window (fall back to all-time counts).
    var sessionStart: Date? {
        health.connectors.compactMap(\.since).min()
            ?? health.primaryConnector?.since
            ?? health.subsystem("guardrail")?.since
    }

    /// High-confidence local agents that DefenseClaw knows how to configure but
    /// which are absent from both config and live /health. These are surfaced as
    /// unmanaged candidates; discovery alone never changes enforcement state.
    var detectedUnconfiguredConnectors: [ConnectorRegistrationCandidate] {
        var managed = Set(config.connectors.map(ConnectorOnboarding.normalizedConnector))
        if let legacy = config.connectorName?.nonEmpty {
            managed.insert(ConnectorOnboarding.normalizedConnector(legacy))
        }
        for name in health.connectors.map(\.name) {
            managed.insert(ConnectorOnboarding.normalizedConnector(name))
        }
        if let primary = health.primaryConnector?.name.nonEmpty {
            managed.insert(ConnectorOnboarding.normalizedConnector(primary))
        }

        var best: [String: ConnectorRegistrationCandidate] = [:]
        for signal in aiSnapshot.signals {
            let name = ConnectorOnboarding.normalizedConnector(signal.supportedConnector)
            let score = max(signal.confidence, signal.identityScore, signal.presenceScore)
            guard !name.isEmpty,
                  signal.state.lowercased() != "gone",
                  score >= 0.8,
                  // Presence must agree (a leftover config dir from an
                  // uninstalled agent keeps identity high forever while
                  // presence decays with the confidence half-life). Older
                  // gateways that omit the axis remain compatible, but an
                  // explicitly reported zero is a real very-low score.
                  signal.hasEligiblePresence(minimum: 0.8),
                  // Only hook connectors have the additive one-click path;
                  // proxy connectors need their dedicated Setup flow.
                  TUIWizards.hookConnectors.contains(name),
                  !managed.contains(name)
            else { continue }

            let candidate = ConnectorRegistrationCandidate(
                name: name,
                confidence: score,
                lastSeen: signal.lastSeen ?? signal.lastActive,
                canConfigureInline: TUIWizards.hookConnectors.contains(name)
            )
            if let current = best[name] {
                let currentDate = current.lastSeen ?? .distantPast
                let candidateDate = candidate.lastSeen ?? .distantPast
                if candidate.confidence < current.confidence
                    || (candidate.confidence == current.confidence && candidateDate <= currentDate) {
                    continue
                }
            }
            best[name] = candidate
        }
        return Self.knownConnectors.compactMap { best[$0] }
    }

    /// Gateway start / stop / restart, shared by Overview and the Gateway
    /// menu. Runs `defenseclaw-gateway <action>` through runCommand and shows
    /// Activity so the live output is visible. `action` comes only from the
    /// fixed UI call sites.
    func runGatewayLifecycle(_ action: String) {
        guard ["start", "stop", "restart"].contains(action) else { return }
        let effect: String
        switch action {
        case "start": effect = "Gateway started"
        case "stop": effect = "Gateway stopped"
        default: effect = "Gateway restarted"
        }
        // Claimed before the Task is scheduled, so an install or an installation
        // switch started while the Task waits for the runner reservation sees
        // the claim and refuses.
        guard claimGatewayLifecycle() == nil else { return }
        selectedPanel = .activity
        Task {
            defer { releaseGatewayLifecycle() }
            let result = await runCommand(
                title: Self.gatewayActionTitle(action.capitalized),
                binary: "defenseclaw-gateway",
                arguments: [action],
                mutation: true,
                category: "daemon",
                origin: "Overview",
                successEffects: [effect],
                refreshOnSuccess: true,
                gatewayLifecycleClaimed: true
            )
            // A refusal before the command starts leaves no Activity row.
            if result.refusedBeforeStart {
                notify(title: "DefenseClaw", body: result.output, id: "gateway-lifecycle-refused-\(Date().timeIntervalSince1970)")
            }
        }
    }

    static let gatewayLifecycleInstallerReason = "DefenseClaw is installing a release, which stops and restarts the gateway itself. Wait for the install to finish, then try again."
    static let gatewayLifecycleBindReason = "DefenseClaw is switching or reloading the selected installation. Wait for it to finish, then try again."

    /// Why a gateway lifecycle claim is refused now, or nil.
    private var gatewayLifecycleClaimRefusal: String? {
        if installerState.isBusy { return Self.gatewayLifecycleInstallerReason }
        if installationBindInProgress { return Self.gatewayLifecycleBindReason }
        return nil
    }

    /// The one admission rule between gateway lifecycle commands and the two
    /// operations that change what they act on: install.sh (it stops, swaps and
    /// restarts the gateway) and an installation bind (it rebinds the runner).
    /// Synchronous on the main actor, so the check and the claim cannot be
    /// split; runReleaseInstaller and bindSelectedInstallation refuse while a
    /// claim is held. Returns the refusal (after a notice), or nil once claimed.
    private func claimGatewayLifecycle() -> String? {
        if let refusal = gatewayLifecycleClaimRefusal {
            notify(title: "DefenseClaw", body: refusal, id: "gateway-lifecycle-claim-\(Date().timeIntervalSince1970)")
            return refusal
        }
        gatewayLifecycleCommandsInFlight += 1
        return nil
    }

    private func releaseGatewayLifecycle() {
        gatewayLifecycleCommandsInFlight -= 1
    }

    func requestGatewayStop() {
        AppDelegate.openMainWindow()
        gatewayStopRequestGeneration = installationGeneration
        gatewayStopConfirmationPresented = true
    }

    /// Runs the Stop the dialog confirmed, only against the installation it
    /// was asked for.
    func confirmGatewayStop() {
        let requested = gatewayStopRequestGeneration
        gatewayStopRequestGeneration = nil
        guard requested == installationGeneration, !installationBindInProgress else {
            notify(
                title: "DefenseClaw",
                body: "The selected installation changed, so the gateway was not stopped. Choose Stop Gateway again for this installation.",
                id: "gateway-stop-stale-\(Date().timeIntervalSince1970)"
            )
            return
        }
        runGatewayLifecycle("stop")
    }

    static func gatewayActionTitle(_ action: String) -> String {
        "\(action) Gateway"
    }

    var overviewNotices: [OverviewNotice] {
        var notices: [OverviewNotice] = []
        let gatewayState = (health.subsystem("gateway")?.state ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let gatewayBroken = !gatewayReachable || !["running", "disabled"].contains(gatewayState)
        let gatewayStandalone = gatewayReachable && gatewayState == "disabled"
        let guardrailOff = !config.guardrailEnabled
        // 1.0.7 runs the venv copy of skill-scanner even when it is not
        // linked into PATH, so an unlinked install is not "unavailable". Until
        // the first pulse resolves the probe paths the answer is unknown, not
        // "unavailable": a venv-only install must not flash the notice at launch.
        let skillScannerAvailable = !probeResolved || ScannerProbe.available(
            "skill-scanner", cliPath: probeCLIPath, shellFound: shellResolvedScanners
        )

        if gatewayBroken && guardrailOff && !skillScannerAvailable {
            notices.append(.init(level: .info, message: "First time? Head to the Setup panel to configure DefenseClaw.", action: .openSetup))
        }
        if gatewayBroken {
            notices.append(.init(level: .error, message: gatewayStartupError
                ?? (gatewayStartupInProgress
                    ? "Starting the gateway automatically…"
                    : "Gateway is offline"),
                action: gatewayStartupInProgress ? nil : .startGateway))
        } else if gatewayStandalone {
            let details = health.subsystem("gateway")?.details ?? [:]
            if let hint = (details["hint"]?.nonEmpty ?? details["summary"]?.nonEmpty) {
                notices.append(.init(level: .info, message: hint))
            }
        }
        if !config.rosterError.isEmpty {
            notices.append(.init(level: .error, message: "Connector roster degraded: \(config.rosterError) - showing a reduced view; check your connector config"))
        }
        if !config.loadError.isEmpty {
            notices.append(.init(level: .error, message: config.loadError))
        }
        let unmanaged = detectedUnconfiguredConnectors
        if !unmanaged.isEmpty {
            let names = unmanaged.map { friendlyConnectorName($0.name) }.joined(separator: ", ")
            notices.append(.init(
                level: .warn,
                message: "Detected but not configured: \(names) - add from the Connectors card or Setup",
                action: .openSetup
            ))
        }
        if installDetected, guardrailOff {
            notices.append(.init(level: .warn, message: "LLM guardrail not configured - set it up in Setup → Guardrail", action: .openSetup))
        }
        if !skillScannerAvailable {
            notices.append(.init(level: .warn, message: "skill-scanner unavailable - repair the DefenseClaw installation"))
        }
        if silentBypassCount > 0 {
            notices.append(.init(level: .warn, message: "\(silentBypassCount) silent LLM bypass event(s) in the last 5m - see Alerts -> egress", action: .openAlerts))
        }
        if let doctor = doctorCache, !doctor.isEmpty {
            let contradicted = doctor.checks.filter { liveHealthContradicts($0) }
            let staleFailures = contradicted.filter { $0.status == "fail" }.count
            let effectiveFailed = max(doctor.failed - staleFailures, 0)
            if effectiveFailed > 0 {
                notices.append(.init(level: .error, message: "Doctor found \(effectiveFailed) failure(s) - see the Doctor card or run: defenseclaw doctor", action: .runHealthCheck))
            } else if !contradicted.isEmpty {
                notices.append(.init(level: .info, message: "Doctor cache shows \(contradicted.count) stale failure(s) that /health disagrees with - run Health Check to refresh", action: .runHealthCheck))
            } else if doctor.isStale() {
                notices.append(.init(level: .info, message: "Doctor cache is stale - run Health Check to re-probe", action: .runHealthCheck))
            }
            let missing = doctor.missingRequiredCredentials
            if !missing.isEmpty {
                let preview = missing.prefix(2).joined(separator: ", ")
                let overflow = missing.count > 2 ? " (+\(missing.count - 2) more)" : ""
                notices.append(.init(level: .error, message: "Missing required API key(s): \(preview)\(overflow) - run: defenseclaw keys fill-missing", action: .openSetup))
            }
        }
        // TUI parity: health=None (gateway unreachable) skips this block —
        // otherwise stale drift/zero-requests notices freeze alongside the
        // "Gateway is offline" error.
        if gatewayReachable, let primary = health.primaryConnector, installDetected {
            let live = primary.name.trimmingCharacters(in: .whitespaces)
            // The drift check compares against the TUI's claw_mode: claw.mode
            // with the loader's "openclaw" default, blank when the config names
            // no connector (NOT connectorMode's fallback chain).
            let configured = config.displayClawMode.trimmingCharacters(in: .whitespaces)
            if ConnectorOnboarding.hasConnectorDrift(configured: configured, live: live,
                                                       registered: Array(config.connectorModes.keys)) {
                notices.append(.init(level: .warn, message: "Connector drift: configured \(friendlyConnectorName(configured)) but gateway is routing for \(friendlyConnectorName(live)) - restart the sidecar after editing claw.mode"))
            }
            if primary.requests == 0, health.uptimeMs > 60_000 {
                notices.append(.init(level: .info, message: Self.zeroRequestsNotice(live: live, uptimeMs: health.uptimeMs)))
            }
        }
        return notices
    }

    /// TUI zero_connector_requests_notice.
    private static func zeroRequestsNotice(live: String, uptimeMs: Int) -> String {
        let name = friendlyConnectorName(live)
        let secs = uptimeMs / 1000
        let h = secs / 3600, m = (secs % 3600) / 60
        let formatted = h > 0 ? "\(h)h \(m)m" : (m > 0 ? "\(m)m" : "\(secs)s")
        switch live.trimmingCharacters(in: .whitespaces).lowercased() {
        case "codex":
            return "\(name) connector has seen 0 hook events after \(formatted) - normal until Codex emits a hook/notify event; verify ~/.codex hooks if this persists"
        case "claudecode":
            return "\(name) connector has seen 0 hook events after \(formatted) - normal until Claude Code emits a hook event; verify Claude Code hooks if this persists"
        case "hermes", "cursor", "devin", "copilot", "antigravity", "opencode", "amp":
            return "\(name) connector has seen 0 hook events after \(formatted) - verify connector hook setup if this persists"
        default:
            return "\(name) connector has seen 0 requests after \(formatted) - verify your agent is dialing the gateway port (gateway.port)"
        }
    }

    /// TUI live_health_contradicts: a cached fail/warn check is STALE when
    /// /health says the subsystem is actually running.
    func liveHealthContradicts(_ check: DoctorCache.Check) -> Bool {
        guard gatewayReachable, ["fail", "warn"].contains(check.status) else { return false }
        func running(_ key: String) -> Bool {
            (health.subsystem(key)?.state ?? "").lowercased() == "running"
        }
        switch check.label.trimmingCharacters(in: .whitespaces).lowercased() {
        case "sidecar api": return running("api")
        case "guardrail proxy": return running("guardrail")
        case "openclaw gateway", "gateway": return running("gateway")
        case let label where label.hasPrefix("otel"): return running("telemetry")
        default: return false
        }
    }

    // MARK: - Doctor box (TUI doctor_box)

    struct DoctorBoxState {
        struct CheckRow: Identifiable {
            var badge: String   // FAIL | WARN | STALE
            var label: String
            var detail: String
            var stale: Bool
            var id: String { "\(badge)-\(label)" }
        }
        var empty = true
        var summaryParts: [String] = []
        var ageLabel = ""
        var stale = false
        var checks: [CheckRow] = []
        var allGreen = false
    }

    var doctorBox: DoctorBoxState {
        let unmanaged = detectedUnconfiguredConnectors
        let registrationCheck: DoctorBoxState.CheckRow? = unmanaged.isEmpty ? nil : .init(
            badge: "WARN",
            label: "Connector registration",
            detail: "Detected but not configured: \(unmanaged.map { friendlyConnectorName($0.name) }.joined(separator: ", ")). Add from the Connectors card.",
            stale: false
        )
        guard let doctor = doctorCache, !doctor.isEmpty else {
            guard let registrationCheck else { return DoctorBoxState() }
            return DoctorBoxState(
                empty: false,
                summaryParts: ["1 warn"],
                checks: [registrationCheck],
                allGreen: false
            )
        }
        let top = doctor.topFailures(3)
        let staleFailures = doctor.checks.filter { $0.status == "fail" && liveHealthContradicts($0) }.count
        let staleWarnings = doctor.checks.filter { $0.status == "warn" && liveHealthContradicts($0) }.count
        let effectiveFailed = max(doctor.failed - staleFailures, 0)
        let effectiveWarned = max(doctor.warned - staleWarnings, 0) + (registrationCheck == nil ? 0 : 1)
        let staleCount = staleFailures + staleWarnings

        var parts: [String] = []
        if doctor.passed > 0 { parts.append("\(doctor.passed) pass") }
        if effectiveFailed > 0 { parts.append("\(effectiveFailed) fail") }
        if effectiveWarned > 0 { parts.append("\(effectiveWarned) warn") }
        if staleCount > 0 { parts.append("\(staleCount) stale") }
        if doctor.skipped > 0 { parts.append("\(doctor.skipped) skip") }

        var rows = top.map { check in
            let contradicted = liveHealthContradicts(check)
            return DoctorBoxState.CheckRow(
                badge: contradicted ? "STALE" : check.status.uppercased(),
                label: check.label,
                detail: contradicted && !check.detail.isEmpty ? "\(check.detail) (live state OK)" : check.detail,
                stale: contradicted
            )
        }
        if let registrationCheck { rows.append(registrationCheck) }
        return DoctorBoxState(
            empty: false,
            summaryParts: parts,
            ageLabel: doctor.ageLabel(),
            stale: doctor.isStale(),
            checks: rows,
            allGreen: rows.isEmpty
        )
    }

    // MARK: - Connectors table rows (TUI _overview_connector_rows)

    /// The dashboard's agent table: configured connectors, active /health
    /// rows, and high-confidence discovered-but-unconfigured candidates.
    /// Discovery never activates a connector; candidates render with an
    /// explicit repair action in Overview.
    var connectorTableRows: [ConnectorHealth] {
        // Configured = the guardrail.connectors roster; the legacy singular
        // connector.name/guardrail.connector shape counts only when the
        // roster is empty — the runtime's active_connectors() treats a
        // populated roster as exclusive, so a stale singular key on a
        // migrated config must not render a ghost row.
        var configured = config.connectors
        if configured.isEmpty, let legacy = config.connectorName?.nonEmpty {
            configured.append(legacy)
        }
        var seen = Set(configured.map { $0.lowercased() })
        var extras: [String] = []
        var liveNames = health.connectors.map(\.name)
        if let primary = health.primaryConnector?.name { liveNames.append(primary) }
        for name in liveNames {
            let lower = name.lowercased()
            guard !lower.isEmpty, seen.insert(lower).inserted else { continue }
            extras.append(name)
        }
        let candidates = detectedUnconfiguredConnectors
        let candidatesByName = Dictionary(uniqueKeysWithValues: candidates.map { ($0.name, $0) })
        var unmanaged: [String] = []
        for candidate in candidates where seen.insert(candidate.name).inserted {
            unmanaged.append(candidate.name)
        }
        let roster = configured
            + extras.sorted { $0.lowercased() < $1.lowercased() }
            + unmanaged.sorted()

        let gatewayState = (health.subsystem("gateway")?.state ?? "").trimmingCharacters(in: .whitespaces)
        let fallbackStatus = !gatewayReachable
            ? "unknown"
            : (gatewayState.lowercased() == "running" ? "active" : (gatewayState.nonEmpty ?? "unknown"))
        return roster.map { name in
            let lower = name.lowercased()
            if let candidate = candidatesByName[ConnectorOnboarding.normalizedConnector(name)] {
                return ConnectorHealth(
                    name: candidate.name,
                    mode: "—",
                    rulePack: "—",
                    lastActivity: candidate.lastSeen,
                    calls: 0,
                    blocks: 0,
                    alerts: 0,
                    state: "not configured",
                    since: nil
                )
            }
            // connectorDisabled stores the raw roster key — match it
            // case-insensitively like every other name comparison here.
            let disabled = connectorIsDisabled(name)
            // Live rows only while the gateway answers — pulse() keeps the
            // last /health snapshot on error, and a frozen "running" row on
            // a dead gateway lies. Offline falls through to the audit-stats
            // fallback whose status is "unknown" (TUI health=None semantics).
            if gatewayReachable, var row = health.connectors.first(where: { $0.name.lowercased() == lower }) {
                if disabled { row.state = "disabled" }
                return row
            }
            // TUI Tier 2: all-time totals; windowed cache only as a last
            // resort on pre-v7 schemas without the connector column.
            let stats = connectorStatsAllTimeCache.first { $0.key.lowercased() == lower }?.value
                ?? connectorStatsCache.first { $0.key.lowercased() == lower }?.value
            // Legacy gateways report the hooked agent only via the singular
            // /health connector object — overlay its live state/counters
            // (only while the gateway answers; see above).
            if gatewayReachable, let primary = health.primaryConnector, primary.name.lowercased() == lower {
                var calls = primary.requests
                if calls == 0 { calls = stats?.hookCalls ?? 0 }
                var blocks = primary.toolBlocks + primary.subprocessBlocks
                if blocks == 0 { blocks = stats?.blocks ?? 0 }
                return ConnectorHealth(
                    name: name,
                    mode: connectorValue(config.connectorModes, for: name)?.nonEmpty ?? config.guardrailMode ?? "observe",
                    rulePack: connectorValue(config.connectorRulePacks, for: name)?.nonEmpty ?? "default",
                    lastActivity: stats?.lastActivity,
                    calls: calls,
                    blocks: blocks,
                    alerts: stats?.alerts ?? 0,
                    state: disabled ? "disabled" : primary.state,
                    since: primary.since
                )
            }
            return ConnectorHealth(
                name: name,
                mode: connectorValue(config.connectorModes, for: name)?.nonEmpty ?? config.guardrailMode ?? "observe",
                rulePack: connectorValue(config.connectorRulePacks, for: name)?.nonEmpty ?? "default",
                lastActivity: stats?.lastActivity,
                calls: stats?.hookCalls ?? 0,
                blocks: stats?.blocks ?? 0,
                alerts: stats?.alerts ?? 0,
                state: disabled ? "disabled" : fallbackStatus,
                since: nil
            )
        }
    }

    // MARK: - Cowork status row

    /// Read the Cowork block of `defenseclaw status --json` off the pulse, so the
    /// refresh never waits on it: `status` starts Python and probes the gateway,
    /// the sidecar and the plugin state, which takes the probe timeouts when the
    /// gateway hangs. Cowork is a Claude Code surface, so the run is skipped
    /// unless that connector is active; it starts at most every
    /// `coworkStatusInterval` seconds and one at a time. `status` exits 1 when it
    /// reports problems and still prints the report, so the output decides: no
    /// readable report (a failed run) keeps the last row, and a report without a
    /// `cowork` object (older runtime, no Cowork on this account) clears it. The
    /// result of a run for an earlier installation is dropped. A run that takes
    /// longer than `coworkStatusTimeout` is cancelled by its run id, as the
    /// background diagnose is, so a wedged `status` cannot hold the in-flight
    /// marker and freeze the row; the cancelled run keeps the last row
    /// (cowork audit review 2 N2).
    private func refreshCoworkStatusInBackground(generation: Int) {
        guard activeConnectorNames.contains(where: { $0.lowercased() == "claudecode" }) else {
            coworkStatus = nil
            lastCoworkStatusFetch = nil
            return
        }
        guard coworkStatusInFlight == nil else { return }
        if let last = lastCoworkStatusFetch, Date().timeIntervalSince(last) < Self.coworkStatusInterval { return }
        lastCoworkStatusFetch = Date()
        coworkStatusInFlight = generation
        let cli = self.cli
        let timeout = Self.coworkStatusTimeout
        Task { [weak self] in
            let runID = UUID()
            let watchdog = Task {
                try? await Task.sleep(for: timeout)
                if !Task.isCancelled { await cli.cancel(runID: runID) }
            }
            let result = await cli.run(arguments: ["status", "--json"], mutation: false, runID: runID)
            watchdog.cancel()
            guard let self else { return }
            if self.coworkStatusInFlight == generation { self.coworkStatusInFlight = nil }
            guard self.installationSnapshotIsCurrent(generation),
                  self.activeConnectorNames.contains(where: { $0.lowercased() == "claudecode" }),
                  !result.cancelled, !result.outputTruncated,
                  result.exitCode == 0 || result.exitCode == 1
            else { return }
            switch CoworkStatus.report(result.output) {
            case .unreadable:
                return
            case .noCowork:
                if self.coworkStatus != nil { self.coworkStatus = nil }
            case .cowork(let parsed):
                if parsed != self.coworkStatus { self.coworkStatus = parsed }
            }
        }
    }

    /// The Cowork rows for the CONFIGURATION box (TUI cowork_overview_rows).
    private var coworkConfigurationRows: [ConfigurationRow] {
        (coworkStatus?.overviewRows(home: NSHomeDirectory()) ?? []).map { .init(label: $0.label, value: $0.value) }
    }

    // MARK: - Configuration box (Overview, parity with the TUI CONFIGURATION panel)

    /// The global CONFIGURATION rows shown above the Connectors table, mirroring
    /// the TUI's "All connectors" configuration view (Agents / Redaction /
    /// Policy posture / Enforcement / Human approval / Environment / dirs / LLM
    /// / AI Defense).
    var configurationRows: [ConfigurationRow] {
        // Connector selected via the shared filter: the box narrows to that
        // connector's rows (TUI _connector_configuration_lines), with the
        // machine-wide settings suffixed "(global)".
        if !connectorFilter.isEmpty {
            return connectorConfigurationRows(connectorFilter)
        }
        // Roster size: live connector rows first, then the config roster.
        let agentCount = health.connectors.isEmpty ? config.connectors.count : health.connectors.count
        let multiConnector = config.connectorModes.count > 1 || config.connectors.count > 1

        // First row: "Agents: N active" when multi-connector, else the single
        // connector's name (TUI's active_connector_name()).
        let agentRow: ConfigurationRow = {
            if multiConnector || agentCount > 1 {
                return .init(label: "Agents", value: "\(agentCount) active")
            }
            let name = (config.connectorName ?? config.connectorMode ?? "").lowercased()
            return .init(label: "Agent", value: name)
        }()

        let redactionProfile = config.redactionDefaultProfile.isEmpty ? "unset" : config.redactionDefaultProfile
        let redaction = "default \(redactionProfile)"
        let approval = config.hiltEnabled ? "ON (min \(config.hiltMinSeverity))" : "OFF"

        // Cowork is a Claude Code surface: its rows sit under the agent row
        // (TUI GAP-0046), in the all-connectors view only.
        var rows: [ConfigurationRow] = [agentRow]
        rows += coworkConfigurationRows
        rows += [
            .init(label: "Redaction", value: redaction),
            .init(label: "Policy posture", value: policyPosture),
            .init(label: "Enforcement", value: enforcementLabel),
            .init(label: "Human approval", value: approval),
            .init(label: "Environment", value: (config.environment?.isEmpty == false ? config.environment! : "unknown")),
            .init(label: "Policy dir", value: config.policyDir?.nonEmpty ?? "—"),
            .init(label: "Data dir", value: config.dataDir?.nonEmpty ?? "—"),
        ]
        if let provider = config.llmProvider?.nonEmpty {
            rows.append(.init(label: "LLM provider", value: provider))
        }
        if let model = config.llmModel?.nonEmpty {
            rows.append(.init(label: "LLM model", value: model))
        }
        if let endpoint = config.aiDefenseEndpoint?.nonEmpty {
            rows.append(.init(label: "AI Defense", value: endpoint))
        }
        return rows
    }

    /// Connector-scoped CONFIGURATION rows (TUI _connector_configuration_lines):
    /// Connector/Mode/Rule pack/Guardrail/Status/Last activity from the live
    /// roster row, then the global posture rows tagged "(global)".
    private func connectorConfigurationRows(_ name: String) -> [ConfigurationRow] {
        let row = health.connectors.first { $0.name.lowercased() == name.lowercased() }
        let mode = row?.mode.nonEmpty ?? connectorValue(config.connectorModes, for: name)?.nonEmpty ?? "?"
        let rulePack = row?.rulePack.nonEmpty ?? connectorValue(config.connectorRulePacks, for: name)?.nonEmpty ?? "default"
        let status = row?.state.nonEmpty ?? "unknown"
        let lastActivity = row?.lastActivity.map { DCDates.relative($0) } ?? "none"
        // Per-connector kill switch (guardrail.connectors.<name>.enabled:
        // false) outranks the global flag, exactly like connector_is_disabled.
        let guardrail = (connectorIsDisabled(name) || !config.guardrailEnabled)
            ? "disabled" : "enabled"
        let redactionProfile = config.redactionDefaultProfile.isEmpty ? "unset" : config.redactionDefaultProfile
        let redaction = "default \(redactionProfile) (global)"
        let approval = config.hiltEnabled ? "ON (global min \(config.hiltMinSeverity))" : "OFF (global)"

        // Exactly the TUI's rows: 8 fixed + optional Environment. LLM/AI
        // Defense rows stay global-view-only.
        var rows: [ConfigurationRow] = [
            .init(label: "Connector", value: "\(friendlyConnectorName(name)) (\(name.lowercased()))"),
            .init(label: "Mode", value: mode),
            .init(label: "Rule pack", value: rulePack),
            .init(label: "Guardrail", value: guardrail),
            .init(label: "Status", value: status),
            .init(label: "Last activity", value: lastActivity),
            .init(label: "Redaction", value: redaction),
            .init(label: "Human approval", value: approval),
        ]
        // The claudecode view also carries the Cowork rows (TUI _connector_configuration_lines).
        if name.lowercased() == "claudecode" { rows += coworkConfigurationRows }
        if let env = config.environment?.nonEmpty {
            rows.append(.init(label: "Environment", value: "\(env) (global)"))
        }
        return rows
    }

    /// Mirrors the TUI's `_policy_posture`.
    private var policyPosture: String {
        let mode = config.guardrailMode?.nonEmpty ?? "observe"
        let scanner = config.guardrailRulePack.nonEmpty ?? "default"
        let packs = Set(config.connectorRulePacks.values.filter { !$0.isEmpty })
        if config.connectorModes.count > 1 {
            let modes = Set(config.connectorModes.values.filter { !$0.isEmpty })
            if packs.count > 1 || modes.count > 1 { return "per-connector (see roster)" }
            let onlyPack = packs.first ?? scanner
            let onlyMode = modes.first ?? mode
            return "all connectors: \(onlyMode) (\(onlyPack))"
        }
        if mode == "action" { return "action: block CRIT, alert MED+ (\(scanner))" }
        return "balanced: block CRIT, alert MED+ (\(scanner))"
    }

    /// Mirrors the TUI's `_enforcement_label`.
    private var enforcementLabel: String {
        if config.connectorModes.count > 1 {
            return "\(config.connectorModes.count) connectors (hook observability)"
        }
        let connector = (config.connectorName ?? config.connectorMode ?? "").lowercased()
        let mode = config.guardrailMode?.nonEmpty ?? "observe"
        if connector.isEmpty { return "not configured (\(mode))" }
        if connector == "openclaw" || connector == "zeptoclaw" {
            return "\(connector) proxy guardrail (\(mode))"
        }
        return "\(connector) hook observability (\(mode))"
    }

    // MARK: - Connector filter (multi-connector parity, connector_filter.py)

    /// Active connector names in roster order — config first, then live health.
    /// ≤1 means single-connector: no filter chrome (the TUI hides the chip).
    /// TUI parity (connector_filter.active_connector_names is config-driven):
    /// the configured roster leads — disabled connectors stay filterable so
    /// their history can be scoped — and live-only names follow.
    var activeConnectorNames: [String] {
        ActiveConnectorRoster.names(
            configured: config.connectors,
            legacy: config.connectorName,
            live: health.connectors.map(\.name),
            primary: health.primaryConnector?.name
        )
    }

    /// Step the filter All → conn0 → conn1 → … → All (collapses to All when ≤1).
    func cycleConnectorFilter() {
        let names = activeConnectorNames
        guard names.count > 1 else { connectorFilter = ""; return }
        let order = [""] + names
        let idx = order.firstIndex(of: connectorFilter) ?? 0
        connectorFilter = order[(idx + 1) % order.count]
    }

    /// True when a row attributed to `connector` is visible under the filter.
    /// All shows everything; an explicit filter requires an exact match and
    /// hides unattributed rows (connector_filter.filter_allows).
    func connectorFilterAllows(_ connector: String) -> Bool {
        let current = connectorFilter.trimmingCharacters(in: .whitespaces).lowercased()
        if current.isEmpty { return true }
        return current == connector.trimmingCharacters(in: .whitespaces).lowercased()
    }

    /// Enforcement metrics scoped to the active connector filter. All → the
    /// shared global snapshot; a selected connector reads its enriched
    /// ConnectorHealth row (live gateway counters with the audit fallback
    /// already applied in pulse(), same as the TUI's CONNECTORS table source)
    /// and Findings narrow to alert rows attributed to that connector.
    var scopedEnforcementMetrics: OverviewEnforcementMetrics {
        guard !connectorFilter.isEmpty else { return overviewEnforcementMetrics }
        let row = health.connectors.first { $0.name.lowercased() == connectorFilter.lowercased() }
        // No live health row (gateway offline / older gateway): fall back to
        // the pulse-cached audit stats, like the TUI's audit-derived scope
        // breakdown.
        let fallback = connectorStatsCache.first { $0.key.lowercased() == connectorFilter.lowercased() }?.value
        return OverviewEnforcementMetrics(
            hookCalls: row?.calls ?? fallback?.hookCalls ?? 0,
            blocks: row?.blocks ?? fallback?.blocks ?? 0,
            findings: unackedAlerts.filter {
                $0.severity > .info && connectorFilterAllows($0.connectorName)
            }.count,
            updatedAt: overviewEnforcementMetrics.updatedAt
        )
    }

    /// The filtered SCANNERS box's "policy" context row: "{mode} · {rule pack}"
    /// from config only (TUI _connector_policy_label — live-row fallbacks
    /// would fabricate "observe · default" where the TUI hides the row).
    var connectorPolicyLabel: String {
        guard !connectorFilter.isEmpty else { return "" }
        let mode = connectorValue(config.connectorModes, for: connectorFilter)?.nonEmpty ?? ""
        let pack = connectorValue(config.connectorRulePacks, for: connectorFilter)?.nonEmpty ?? ""
        return [mode, pack].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    // MARK: - Per-connector aibom coverage (TUI _request_enforcement_inventory)

    /// One snapshot per connector from `aibom scan --json --connector <name>`,
    /// shared by the filtered Overview boxes. nil entry = not yet loaded
    /// ("scan pending" in the UI).
    var enforcementInventory: [String: ConnectorScanMetrics] = [:]
    @ObservationIgnored private var enforcementInventoryRequested = false
    private var enforcementInventoryInProgress = false

    /// One-shot per app session, multi-connector only — dispatches the same
    /// per-connector aibom scans the Inventory panel runs and caches the
    /// coverage counts. Renders keep calling this idempotently.
    func requestEnforcementInventory() {
        guard installationMutationsAllowed,
              !installationBindInProgress,
              !enforcementInventoryRequested,
              activeConnectorNames.count > 1
        else { return }
        let generation = installationGeneration
        let connectorNames = activeConnectorNames
        enforcementInventoryRequested = true
        enforcementInventoryInProgress = true
        Task {
            defer { enforcementInventoryInProgress = false }
            for name in connectorNames {
                guard installationSnapshotIsCurrent(generation) else { return }
                let result = await cli.run(
                    arguments: ["aibom", "scan", "--json", "--connector", name],
                    mutation: true
                )
                guard installationSnapshotIsCurrent(generation) else { return }
                guard result.succeeded,
                      let parsed = InventoryOutputParser.parse(result.output),
                      let document = parsed.documents.first
                else { continue }
                enforcementInventory[name] = Self.scanMetrics(from: document)
            }
        }
    }

    /// TUI _connector_scan_metrics: verdict sets BLOCK/ALLOW over skills;
    /// scanned = skills+plugins carrying any scan_* evidence; scannable =
    /// |skills| + |plugins|; MCPs have no verdicts (count only).
    private static func scanMetrics(from document: [String: Any]) -> ConnectorScanMetrics {
        let blockSet: Set<String> = ["block", "blocked", "deny", "denied", "quarantine", "quarantined"]
        let allowSet: Set<String> = ["allow", "allowed", "clean", "ok", "pass"]
        let skills = (document["skills"] as? [[String: Any]]) ?? []
        let plugins = (document["plugins"] as? [[String: Any]]) ?? []
        let mcps = (document["mcp"] as? [[String: Any]]) ?? []

        func verdict(_ item: [String: Any]) -> String {
            ((item["policy_verdict"] as? String)?.nonEmpty
                ?? (item["verdict"] as? String) ?? "").lowercased()
        }
        func hasScanEvidence(_ item: [String: Any]) -> Bool {
            if let target = item["scan_target"] as? String, !target.isEmpty { return true }
            if let findings = item["scan_findings"] as? Int, findings > 0 { return true }
            if let severity = item["scan_severity"] as? String, !severity.isEmpty { return true }
            return false
        }

        return ConnectorScanMetrics(
            skills: skills.count,
            skillsBlocked: skills.filter { blockSet.contains(verdict($0)) }.count,
            skillsAllowed: skills.filter { allowSet.contains(verdict($0)) }.count,
            mcps: mcps.count,
            scanned: (skills + plugins).filter(hasScanEvidence).count,
            scannable: skills.count + plugins.count
        )
    }

    /// Connector roster for filesystem catalog scans: live health first,
    /// then config's guardrail.connectors, then every known connector so
    /// the panels work regardless of agent type.
    /// Every agent DefenseClaw knows how to hook — the catalog-scan and
    /// Connectors-table fallback roster.
    static let knownConnectors = ["openclaw", "zeptoclaw", "codex", "claudecode", "hermes",
                                  "cursor", "devin", "copilot",
                                  "antigravity", "opencode", "amp", "kiro"]

    func configuredConnectors() -> [String] {
        let fromHealth = health.connectors.map(\.name)
        if !fromHealth.isEmpty { return fromHealth }
        if !config.connectors.isEmpty { return config.connectors }
        return Self.knownConnectors
    }

    /// The launch-time counterpart of the blocking check in pulse(): run
    /// `config validate` off the pulse path and raise the banner if the file
    /// does not load. Only this signature's verdict is applied.
    private func validateConfigInBackground(generation: Int, signature: String) {
        Task { [weak self] in
            guard let self else { return }
            let validation = await self.cli.run(arguments: ["config", "validate"], mutation: false)
            guard self.installationSnapshotIsCurrent(generation), self.lastConfigSignature == signature else { return }
            guard let problem = ConfigValidation.invalidConfigSummary(
                fileName: self.installationContext.configURL.lastPathComponent,
                exitCode: validation.exitCode, output: validation.output, cancelled: validation.cancelled
            ) else { return }
            if self.config.loadError.isEmpty { self.config.loadError = problem }
        }
    }

    func reloadConfig() {
        Task {
            let selected = selectedInstallationContext()
            if selected != installationContext,
               !selected.hasSamePaths(as: installationContext),
               !installationContextSwitchAllowed {
                return
            }
            await bindSelectedInstallation(resolved: selected)
            await resolveProbePaths(force: true) // path override may have changed
            await pulse()
        }
    }

    /// One-click repair for a scanner that exists in the DefenseClaw install
    /// but isn't linked into a PATH dir: recreate the installer's
    /// ~/.local/bin symlinks (binary + its -api/-pre-commit siblings), then
    /// re-probe so the row flips to "installed" immediately. The plan is
    /// decided in Swift (never clobbers a working link or a real file) but
    /// each mutation runs as a recorded /bin/ln step so the Activity pane
    /// shows exactly what changed on disk.
    func fixScanner(_ status: ScannerStatus) {
        guard installationMutationsAllowed, !installationBindInProgress else { return }
        guard let source = status.fixSource else { return }
        guard scannerFixInFlight.insert(status.name).inserted else { return }
        let generation = installationGeneration
        scannerFixError = nil
        Task {
            defer { scannerFixInFlight.remove(status.name) }
            let plan: [ScannerProbe.PlannedLink]
            do {
                plan = try ScannerProbe.linkPlan(name: status.name, source: source)
            } catch {
                scannerFixError = "\(status.name): \(error.localizedDescription)"
                return
            }
            if !plan.isEmpty {
                let binDir = FileManager.default.homeDirectoryForCurrentUser.path + "/.local/bin"
                let mkdir = await runCommand(
                    title: "Prepare ~/.local/bin",
                    binary: "/bin/mkdir",
                    arguments: ["-p", binDir],
                    category: "setup",
                    origin: "Scanners Fix"
                )
                guard installationSnapshotIsCurrent(generation) else { return }
                guard mkdir.succeeded else {
                    scannerFixError = "\(status.name): could not create ~/.local/bin (exit \(mkdir.exitCode))."
                    return
                }
                for link in plan {
                    let result = await runCommand(
                        title: "Link \(link.target) into ~/.local/bin",
                        binary: "/bin/ln",
                        arguments: ["-sfh", link.source, link.destination],
                        category: "setup",
                        origin: "Scanners Fix",
                        successEffects: ["\(link.target) linked into ~/.local/bin"]
                    )
                    guard installationSnapshotIsCurrent(generation) else { return }
                    guard result.succeeded else {
                        scannerFixError = "\(status.name): linking \(link.target) failed (exit \(result.exitCode))."
                        return
                    }
                }
            }
            guard installationSnapshotIsCurrent(generation) else { return }
            let guardrailState = health.subsystems.first { $0.name == "guardrail" }?.state
            scanners = ScannerProbe.statuses(
                config: config,
                guardrailState: guardrailState,
                missingCredentials: (doctorCache?.isEmpty == false) ? doctorCache!.missingRequiredCredentials : nil,
                cliPath: probeCLIPath,
                shellFound: shellResolvedScanners
            )
        }
    }

    private func connectorValue(_ values: [String: String], for name: String) -> String? {
        values.first { $0.key.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    private func connectorIsDisabled(_ name: String) -> Bool {
        config.connectorDisabled.contains { $0.caseInsensitiveCompare(name) == .orderedSame }
    }

    private func notify(title: String, body: String, id: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
