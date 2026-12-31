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

import LocalAuthentication
import Security
import SwiftUI

struct VisualMonitoringSettings: View {
    @Environment(AppState.self) private var appState
    private let showsActionReview: Bool
    private static let codexReviewKey = "connectors.codex.native_review_team_id"

    @State private var preview: (name: String, image: CGImage)?
    @State private var previewTask: Task<Void, Never>?
    @State private var previewCountdown: Int?
    @State private var apiKey = ""
    @State private var displayIssue: String?
    @State private var rulesIssue: String?
    @State private var credentialIssue: String?
    @State private var automaticIssue: String?
    @State private var updatingVisualMonitoring = false
    @State private var codexReviewIssue: String?
    @State private var updatingCodexReview = false
    @State private var codexRegistration: (scope: String, status: CodexNativeReviewStatus?)?
    @State private var automaticHoldDesktopOnMatch = false
    @State private var holdDesktopOnMatch = false
    @State private var draftRules: [VisualMonitoringRule] = []

    init(showsActionReview: Bool = false) {
        self.showsActionReview = showsActionReview
    }

    private var monitor: VisualMonitor { appState.visualMonitor }
    private var editingPreview: Bool { previewCountdown != nil }
    private var activeRuleCount: Int { draftRules.filter { $0.isActive && !$0.trimmed.prompt.isEmpty }.count }
    private var ruleEditingUnavailable: Bool {
        monitor.active || monitor.busy || updatingVisualMonitoring || !appState.visualMonitoringAvailable
    }
    private var codexReviewTeam: String { appState.config.raw[Self.codexReviewKey]?.string ?? "" }
    private var codexRegistrationScope: String {
        "\(appState.installationGeneration)/\(appState.configDiskGeneration)/\(codexReviewTeam)"
    }
    private var codexRegistrationRefreshID: String {
        "\(codexRegistrationScope)/\(appState.health.fetchedAt.timeIntervalSinceReferenceDate)/\(appState.gatewayReachable)/\(updatingCodexReview)"
    }

    var body: some View {
        Form {
            if showsActionReview {
                if appState.installationMutationsAllowed {
                    SkydiveTaskControlView()
                }
                Section("Action Review") {
                    Text("DefenseClaw opens Action Review when a supported integration holds an action for your decision.")
                    LabeledContent("Approve or cancel", value: "Decide whether the held action proceeds")
                    LabeledContent("Take or return control", value: "Available when the integration can hand off its app or tab")
                    LabeledContent("Skydive", value: "Native action review unavailable")
                }
                codexReviewSection
            }
            if appState.installationMutationsAllowed {
                automaticScreenMonitoringSection
                visualRulesSection
                visualCredentialsSection
                if !appState.visualMonitoringEnabled {
                    manualScreenMonitoringSection
                }
            } else {
                Section("Screen Monitoring") {
                    Text("Screen Monitoring is unavailable for this installation.")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { loadSavedVisualSettings() }
        .task(id: codexRegistrationRefreshID) { await loadCodexRegistration() }
        .onChange(of: monitor.active) { _, active in
            if !active { holdDesktopOnMatch = false }
        }
        .onChange(of: draftRules) { _, _ in rulesIssue = nil }
        .onChange(of: appState.installationGeneration) { _, _ in
            previewTask?.cancel()
            preview = nil
            apiKey = ""
            automaticIssue = nil
            credentialIssue = nil
            rulesIssue = nil
            loadSavedVisualSettings()
            codexReviewIssue = nil
            codexRegistration = nil
        }
        .onChange(of: appState.gatewayReachable) { _, reachable in
            if !reachable { codexRegistration = nil }
        }
        .onDisappear { previewTask?.cancel() }
    }

    private var codexReviewSection: some View {
        let requested = !codexReviewTeam.isEmpty
        return Section("Codex Computer Use") {
            Text("A matching action-mode policy can require macOS authentication before Codex runs the held Computer Use call.")
            LabeledContent("Review request", value: requested ? "Requested" : "Off")
            codexRegistrationStatus
            Text("Relaunch Codex Desktop after saving or clearing the request. Hook registration applies to new sessions.")
                .foregroundStyle(.secondary)
            if !appState.installationMutationsAllowed {
                Text("Available on per-user DefenseClaw installations.").foregroundStyle(.secondary)
            } else if let team = Self.installedReviewSigningTeam {
                Button(requested ? "Authenticate to clear review" : "Request Codex review") {
                    Task { await updateCodexReview(requested: !requested, team: team) }
                }
                .disabled(updatingCodexReview)
            } else {
                Text("Open the Developer ID–signed DefenseClaw app from Applications to change this request.")
                    .foregroundStyle(.secondary)
            }
            if let codexReviewIssue { Text(codexReviewIssue).foregroundStyle(.red) }
        }
    }

    @ViewBuilder
    private var codexRegistrationStatus: some View {
        let current = codexRegistration?.scope == codexRegistrationScope ? codexRegistration : nil
        if updatingCodexReview {
            LabeledContent("Hook registration", value: "Checking")
        } else if appState.gatewayReachable, let status = current?.status {
            LabeledContent("Hook registration", value: status.state.rawValue.capitalized)
            if !status.message.isEmpty { Text(verbatim: status.message).foregroundStyle(.secondary) }
        } else if !appState.gatewayReachable || current != nil {
            LabeledContent("Hook registration", value: "Unverified")
            Text("Could not read the hook registration from the gateway.").foregroundStyle(.secondary)
        } else {
            LabeledContent("Hook registration", value: "Checking")
        }
    }

    private func loadCodexRegistration() async {
        guard showsActionReview, appState.gatewayReachable, !updatingCodexReview else { return }
        let scope = codexRegistrationScope
        let status = try? await appState.codexNativeReviewStatus(generation: appState.installationGeneration)
        guard !Task.isCancelled, appState.gatewayReachable, !updatingCodexReview,
              scope == codexRegistrationScope else { return }
        codexRegistration = (scope, status)
    }

    private static let installedReviewSigningTeam: String? = {
        let bundle = Bundle.main
        let installedPath = "/Applications/DefenseClawMac.app"
        let executablePath = installedPath + "/Contents/MacOS/DefenseClawMac"
        var code: SecCode?
        var requirement: SecRequirement?
        guard geteuid() != 0, bundle.bundleIdentifier == GatewayAdminPolicy.appIdentifier,
              bundle.bundleURL.path == installedPath, bundle.bundleURL.resolvingSymlinksInPath().path == installedPath,
              let executable = bundle.executableURL, executable.path == executablePath,
              executable.resolvingSymlinksInPath().path == executablePath,
              let team = GatewayAdminPolicy.teamIdentifier,
              SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(GatewayAdminPolicy.appRequirement as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return nil }
        return team
    }()

    private func updateCodexReview(requested: Bool, team: String) async {
        guard !updatingCodexReview, appState.installationMutationsAllowed else { return }
        updatingCodexReview = true
        codexReviewIssue = nil
        codexRegistration = nil
        defer { updatingCodexReview = false }
        let generation = appState.installationGeneration
        if !requested {
            let context = LAContext()
            context.touchIDAuthenticationAllowableReuseDuration = 0
            do {
                guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "clear the Codex review request") else { return }
            } catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
                return
            } catch {
                if appState.installationGeneration == generation {
                    codexReviewIssue = "macOS could not authenticate you to clear the Codex review request."
                }
                return
            }
        }
        guard appState.installationGeneration == generation, appState.installationMutationsAllowed else { return }
        let arguments = requested
            ? ["config", "set", "--json", Self.codexReviewKey, "\"\(team)\""]
            : ["config", "unset", Self.codexReviewKey]
        let result = await appState.runCommand(
            title: requested ? "Request Codex review" : "Clear Codex review request",
            arguments: arguments, category: "setup", origin: "Computer Use", refreshOnSuccess: true
        )
        if appState.installationGeneration == generation, !result.succeeded, !result.cancelled {
            codexReviewIssue = "Could not save the Codex review setting. See Activity for details."
        }
    }

    private var automaticScreenMonitoringSection: some View {
        let status = appState.visualMonitoringStatus
        let enabled = appState.visualMonitoringEnabled
        return Section("Automatic Screen Monitoring") {
            LabeledContent("Status") { Text(verbatim: status.title) }
            if let detail = status.detail {
                Text(verbatim: detail).foregroundStyle(.secondary)
            }
            Text("DefenseClaw starts monitoring whenever the Skydive app is running, including when it is idle. Quit Skydive or turn off automatic monitoring to stop. Use a manual session for Codex Computer Use.")
            Text("DefenseClaw sends changed images of the entire display under the pointer and your active rules directly to TypeSafe for Jev. Images may include your own activity, other apps, and personal or confidential information. TypeSafe charges apply.")
            Text(VisualJevClient.imageSupportNotice)
                .foregroundStyle(.secondary)
            Toggle("Hold foreground clicks when an automatic Skydive rule matches", isOn: $automaticHoldDesktopOnMatch)
                .disabled(updatingVisualMonitoring || monitor.active || monitor.busy || editingPreview
                          || !appState.visualMonitoringAvailable)
            Button(enabled ? "Save Skydive Monitoring Settings" : "Enable Skydive Monitoring and Send to TypeSafe") {
                Task { await saveAutomaticMonitoring() }
            }
            .buttonStyle(.borderedProminent)
            .disabled(activeRuleCount == 0 || updatingVisualMonitoring || monitor.active || monitor.busy || editingPreview
                      || !appState.visualMonitoringAvailable)
            if enabled {
                if appState.canResumeSkydiveMonitoring {
                    Button("Resume Monitoring") { appState.resumeSkydiveMonitoring() }
                        .disabled(updatingVisualMonitoring)
                }
                Button("Turn Off Automatic Monitoring") {
                    Task { await updateVisualSettings { await appState.disableVisualMonitoring() } }
                }
                .disabled(updatingVisualMonitoring || monitor.holdingDesktop || !appState.visualMonitoringAvailable)
            }
            if let automaticIssue { Text(automaticIssue).foregroundStyle(.red) }
        }
    }

    private var visualRulesSection: some View {
        Section("Visual Rules") {
            if monitor.active {
                LabeledContent("Active rules", value: monitor.activeRules.count.formatted())
                ForEach(monitor.activeRules, id: \.id) { rule in
                    LabeledContent("Rule \(rule.id.replacingOccurrences(of: "rule_", with: ""))") {
                        Text(verbatim: rule.prompt)
                    }
                }
                Text("Stop monitoring to edit visual rules.").foregroundStyle(.secondary)
            } else {
                LabeledContent("Active rules", value: "\(activeRuleCount) of \(draftRules.count)")
                if draftRules != appState.visualMonitoringRules {
                    Text("Save rules to keep these changes. A manual session uses the active rules shown here.")
                        .foregroundStyle(.secondary)
                }
                Group {
                    ForEach($draftRules) { $rule in
                        let id = rule.id
                        let number = (draftRules.firstIndex { $0.id == id } ?? 0) + 1
                        HStack(alignment: .top, spacing: 12) {
                            TextField("Condition", text: $rule.prompt, axis: .vertical)
                                .lineLimit(1...4)
                                .accessibilityLabel("Rule \(number) condition")
                            Toggle(rule.isActive ? "Active" : "Inactive", isOn: $rule.isActive)
                                .toggleStyle(.switch)
                                .accessibilityLabel("Rule \(number) active")
                            Button(role: .destructive) {
                                draftRules.removeAll { $0.id == id }
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Remove rule \(number)")
                        }
                    }
                    Button("Add rule", systemImage: "plus") { draftRules.append(VisualMonitoringRule(prompt: "")) }
                        .disabled(draftRules.count >= VisualJevClient.maximumRules)
                    Button("Save rules") { Task { await saveRules() } }
                        .disabled(draftRules == appState.visualMonitoringRules)
                }
                .disabled(ruleEditingUnavailable)
                if activeRuleCount == 0 {
                    Text("Turn on at least one visual rule to start monitoring.").foregroundStyle(.secondary)
                }
                if let rulesIssue { Text(rulesIssue).foregroundStyle(.red) }
            }
        }
    }

    private var visualCredentialsSection: some View {
        Section("TypeSafe key") {
            SecureField("TypeSafe API key", text: $apiKey)
            Text("Saving automatic settings or starting a manual session stores the key you enter in macOS Keychain. Leave this field empty to reuse the saved key.")
                .font(.caption).foregroundStyle(.secondary)
            Button("Forget saved key") {
                Task {
                    await updateVisualSettings {
                        try await appState.forgetVisualMonitoringKey()
                        apiKey = ""
                    }
                }
            }
            if let credentialIssue { Text(credentialIssue).foregroundStyle(.red) }
        }
        .disabled(monitor.active || monitor.busy || updatingVisualMonitoring)
    }

    private var manualScreenMonitoringSection: some View {
        Section("Manual Screen Monitoring") {
            Text("Start a manual session for this task. It sends changed images of the entire display under the pointer and your active rules to TypeSafe. Images can include activity from your own clicks. Click Stop Manual Session when the task ends.")
            Text("Click Preview Display, then move the pointer to the display you want to inspect. DefenseClaw takes a local preview after three seconds.")
            Button("Preview Display") {
                guard !editingPreview else { return }
                previewCountdown = 3
                previewTask = Task { await loadPreview() }
            }
            .disabled(monitor.active || monitor.busy || editingPreview || updatingVisualMonitoring
                      || !appState.visualMonitoringAvailable)
            if let previewCountdown {
                ProgressView(previewCountdown > 0 ? "Move the pointer now. Preview in \(previewCountdown) s." : "Preparing display preview…")
            }
            if let preview, !monitor.active {
                VStack(alignment: .leading, spacing: 8) {
                    Text(preview.name).font(.headline)
                    Image(decorative: preview.image, scale: 1)
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 240)
                        .accessibilityLabel("Preview of \(preview.name)")
                }
            }
            if let displayIssue {
                Text(displayIssue).foregroundStyle(.red)
            } else {
                Text(monitor.status).foregroundStyle(.secondary)
            }
            Toggle("Hold foreground clicks when a manual rule matches", isOn: monitor.active
                   ? .constant(monitor.holdsDesktopOnMatch) : $holdDesktopOnMatch)
                .disabled(monitor.active || monitor.busy || updatingVisualMonitoring)
            Text("Capture and uploads pause during a hold. Authenticate with macOS to resume clicks or stop monitoring. Actions already underway and background automation may continue.")
                .foregroundStyle(.secondary)
            if monitor.active {
                Button("Stop Manual Session") { Task { await monitor.stop() } }
                    .disabled(monitor.holdingDesktop)
            } else {
                Button("Start Manual Session and Send to TypeSafe") { Task { await startManualSession() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(preview == nil || activeRuleCount == 0 || monitor.busy || editingPreview
                              || updatingVisualMonitoring || !appState.visualMonitoringAvailable)
            }
            if !monitor.active && monitor.inputTokens > 0 {
                Text("Reported input tokens \(monitor.inputTokens.formatted())")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func loadSavedVisualSettings() {
        automaticHoldDesktopOnMatch = appState.automaticVisualHoldEnabled
        draftRules = appState.visualMonitoringRules
    }

    private func saveRules() async {
        guard !ruleEditingUnavailable, let rules = validatedRules() else { return }
        await updateVisualSettings {
            try appState.saveVisualRules(rules)
            draftRules = appState.visualMonitoringRules
        }
    }

    private func saveAutomaticMonitoring() async {
        guard !updatingVisualMonitoring, !monitor.active, !monitor.busy, !editingPreview,
              appState.visualMonitoringAvailable, let settings = validatedVisualSettings() else { return }
        await updateVisualSettings {
            try await appState.enableVisualMonitoring(
                rules: settings.rules, apiKey: settings.key, holdDesktopOnMatch: automaticHoldDesktopOnMatch
            )
            draftRules = appState.visualMonitoringRules
            apiKey = ""
        }
    }

    private func updateVisualSettings(_ apply: () async throws -> Void) async {
        guard !updatingVisualMonitoring, !monitor.holdingDesktop else { return }
        let generation = appState.installationGeneration
        updatingVisualMonitoring = true
        automaticIssue = nil
        credentialIssue = nil
        defer { updatingVisualMonitoring = false }
        do {
            try await apply()
        } catch let error as VisualMonitoringSetupError {
            guard appState.installationGeneration == generation else { return }
            switch error {
            case .settingsUnavailable: automaticIssue = error.errorDescription
            case .invalidRules, .noActiveRules: rulesIssue = error.errorDescription
            case .missingKey, .invalidKey, .keychainUnavailable: credentialIssue = error.errorDescription
            }
        } catch {
            if appState.installationGeneration == generation {
                automaticIssue = "Could not save screen monitoring settings."
            }
        }
    }

    private func loadPreview() async {
        defer {
            previewCountdown = nil
            previewTask = nil
        }
        guard !Task.isCancelled, !monitor.active, !monitor.busy, appState.visualMonitoringAvailable else { return }
        displayIssue = nil
        preview = nil
        do {
            for remaining in (1...3).reversed() {
                previewCountdown = remaining
                try await Task.sleep(for: .seconds(1))
            }
            guard !monitor.active, !monitor.busy, appState.visualMonitoringAvailable else { return }
            previewCountdown = 0
            let displayPreview = try await monitor.previewDisplayUnderPointer()
            try Task.checkCancellation()
            guard appState.visualMonitoringAvailable else { return }
            preview = displayPreview
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled else { return }
            displayIssue = (error as? LocalizedError)?.errorDescription
                ?? "Could not preview the display under the pointer. Check Screen Recording access in macOS System Settings and try again."
        }
    }

    private func startManualSession() async {
        guard preview != nil, !editingPreview, !monitor.active, !monitor.busy, !updatingVisualMonitoring,
              appState.visualMonitoringAvailable, let settings = validatedVisualSettings() else { return }
        displayIssue = nil
        do {
            let key: String
            if let supplied = settings.key {
                try VisualJevKey.store(supplied)
                key = supplied
            } else {
                guard let saved = try VisualJevKey.read(), VisualJevKey.isValid(saved) else {
                    credentialIssue = "Enter your TypeSafe API key."
                    return
                }
                key = saved
            }
            apiKey = ""
            preview = nil
            await appState.startVisualMonitor(
                rules: VisualMonitoringPreference.activeRules(from: settings.rules), key: key, holdDesktopOnMatch: holdDesktopOnMatch
            )
        } catch {
            credentialIssue = "Could not use the TypeSafe key in macOS Keychain."
        }
    }

    private func validatedRules() -> [VisualMonitoringRule]? {
        rulesIssue = nil
        let rules = draftRules.map(\.trimmed)
        guard VisualMonitoringPreference.validRules(rules) else {
            rulesIssue = VisualMonitoringSetupError.invalidRules.errorDescription
            return nil
        }
        return rules
    }

    private func validatedVisualSettings() -> (rules: [VisualMonitoringRule], key: String?)? {
        credentialIssue = nil
        guard let rules = validatedRules() else { return nil }
        guard rules.contains(where: \.isActive) else {
            rulesIssue = VisualMonitoringSetupError.noActiveRules.errorDescription
            return nil
        }
        let supplied = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard supplied.isEmpty || VisualJevKey.isValid(supplied) else {
            credentialIssue = "Enter a valid TypeSafe API key."
            return nil
        }
        return (rules, supplied.isEmpty ? nil : supplied)
    }
}
