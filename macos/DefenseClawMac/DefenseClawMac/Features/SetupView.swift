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

// Setup panel (spec §9.13): TUI setup workflows as data-driven native forms,
// each ending in a review step that shows the exact `defenseclaw setup …`
// command before applying via CLIRunner. Plus a typed config editor whose
// section catalog is dumped from the installed runtime (self-updating on
// runtime upgrades) and whose saves go through the runtime's own writer.

import SwiftUI

// MARK: - Wizard model (data-driven; one table per wizard)

struct WizardField: Identifiable {
    enum Kind {
        case text(placeholder: String)
        case secure(placeholder: String)
        case choice(options: [String])
        case bool       // click-style paired flag: --key / --no-key
        case flagOnly   // bare flag: emit --key when on, nothing when off
    }

    let key: String          // CLI flag name, e.g. "provider" → --provider=
    let label: String
    let kind: Kind
    var defaultValue: String = ""
    /// Only shown when (other field key, required value) matches — ports _SETUP_DRIVER_FLAGS.
    var visibleWhen: (key: String, equals: [String])? = nil
    /// Optional second condition, ANDed with visibleWhen (e.g. action==setup
    /// AND connector is a proxy connector).
    var visibleWhen2: (key: String, equals: [String])? = nil
    /// Optional third driver for provider-family auth subgroups.
    var visibleWhen3: (key: String, equals: [String])? = nil
    var help: String = ""
    /// TUI form rule (tui/panels/setup.py _wizard_args): a field left at the
    /// value it opened on emits no flag, a change always emits one — so an
    /// untouched Run never rewrites a setting the CLI would otherwise keep.
    var emitsOnlyOnChange: Bool = false
    /// Hidden on runtimes older than this major (runtime 1.0.x additions
    /// a 0.8.x CLI rejects as unknown options). An unknown runtime version
    /// counts as pre-1.0, as SecretStandardInputTransport does.
    var minimumRuntimeMajor: Int? = nil
    /// On pre-1.0 runtimes the field takes this kind (a click `is_flag`
    /// toggle has no --no- form; a choice list is narrower) and default.
    var legacyKind: Kind? = nil
    var legacyDefault: String? = nil

    var id: String { key }
}

struct WizardDefinition: Identifiable {
    let id: String
    let title: String
    let icon: String
    let blurb: String
    /// Verb prefix, e.g. ["setup", "llm"] or ["setup"] (+ commandField) or ["agent", "discovery"].
    let baseArgs: [String]
    /// Field whose VALUE becomes the next positional argument (the subcommand),
    /// optionally renamed via commandMap — e.g. connector "claudecode" → "claude-code".
    var commandField: String? = nil
    var commandMap: [String: String] = [:]
    /// Append --yes (only where the CLI supports -y/--yes).
    var appendYes: Bool = false
    /// Append --non-interactive (setup llm / guardrail style commands, which
    /// otherwise treat flags as prompt pre-fills and still prompt — aborting
    /// without a TTY).
    var appendNonInteractive: Bool = false
    /// True for subcommands with no flags — they only run as interactive
    /// terminal wizards, so the sheet offers Copy Command instead of Apply.
    var interactiveOnly: Bool = false
    /// Optional exact argv builder for setup areas whose command shape is
    /// conditional or emits follow-up commands. The Bool requests masked
    /// secret values for review display.
    var commandBuilder: (([String: String], Bool) -> [[String]])? = nil
    /// Field delivered through stdin instead of argv (currently `keys set`).
    var secretInputField: String? = nil
    /// Secret fields exported only to the child process environment. Values
    /// are masked in review and Activity history and never enter argv.
    var secretEnvironment: (([String: String]) -> [String: String])? = nil
    /// Optional form validation. Returning a message keeps Review disabled and
    /// surfaces the same requirement before invoking the CLI.
    var validation: (([String: String]) -> String?)? = nil
    /// Optional live-config prefill: values derived from config.yaml override
    /// static defaults so an untouched apply never resets current posture.
    var liveDefaults: ((YAMLNode) -> [String: String])? = nil
    let fields: [WizardField]
}

// MARK: - Setup panel

struct SetupView: View {
    @Environment(AppState.self) private var appState
    @State private var activeWizard: WizardDefinition?
    @State private var showRedactionPolicy = false
    @State private var showRuntimeControls = false
    @State private var wizardSearch = ""

    /// Presentation grouping for the setup wizards. Layout only: the wizard
    /// catalog is TUIWizards.all, and any wizard not named here lands in
    /// "More" so a newly ported one is never hidden.
    private static let groupOrder: [(title: String, caption: String, ids: [String])] = [
        ("Essentials", "What most installs need: agents, keys, the model, and the gateway.",
         ["connector", "credentials", "llm", "guardrail", "gateway"]),
        ("Protection", "Scanners, enforcement actions, sandboxing, and discovery.",
         ["skill-scanner", "mcp-scanner", "guardrail-actions", "sandbox", "acp-guard",
          "ai-discovery", "trusted-paths", "token-rotation"]),
        ("Integrations", "Send findings and telemetry elsewhere, or add external catalogs and providers.",
         ["ai-defense", "splunk", "splunk-dashboards", "galileo", "local-observability",
          "observability", "webhooks", "notification-routing", "registries", "custom-providers"]),
    ]

    private var wizardGroups: [(title: String, caption: String, wizards: [WizardDefinition])] {
        let query = wizardSearch.trimmingCharacters(in: .whitespaces).lowercased()
        func matches(_ wizard: WizardDefinition) -> Bool {
            query.isEmpty || wizard.title.lowercased().contains(query) || wizard.blurb.lowercased().contains(query)
        }
        var remaining = TUIWizards.all
        var groups: [(title: String, caption: String, wizards: [WizardDefinition])] = []
        for group in Self.groupOrder {
            let wizards = group.ids.compactMap { id in remaining.first { $0.id == id } }
            remaining.removeAll { group.ids.contains($0.id) }
            let visible = wizards.filter(matches)
            if !visible.isEmpty { groups.append((group.title, group.caption, visible)) }
        }
        let rest = remaining.filter(matches)
        if !rest.isEmpty { groups.append(("More", "", rest)) }
        return groups
    }

    private static let routingDestination = "Model Routing, Budgets & Usage"
    private static let runtimeControlsDestination = "Guardrail Cascade & Runtime Controls…"
    private static let substrateDestination = "Agent Substrate"
    private static let redactionDestination = "Redaction Policy — inspect profiles, buckets, destinations, and routes"

    /// Search filters the Policy and Runtime destinations as it does wizard tiles.
    private func destinationMatches(_ title: String) -> Bool {
        let query = wizardSearch.trimmingCharacters(in: .whitespaces).lowercased()
        return query.isEmpty || title.lowercased().contains(query)
    }

    private var policyDestinationsVisible: Bool {
        [Self.routingDestination, Self.runtimeControlsDestination, Self.substrateDestination, Self.redactionDestination]
            .contains(where: destinationMatches)
    }

    private func wizardTile(_ wizard: WizardDefinition) -> some View {
        Button {
            activeWizard = wizard
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: wizard.icon)
                        .font(.title3)
                        .foregroundStyle(Cisco.blue)
                    Text(wizard.title).font(.headline)
                    Spacer()
                }
                Text(wizard.blurb)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(12)
            .frame(height: 92)
            .background(Cisco.surfacePanel, in: RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
        .disabled(!appState.installationMutationsAllowed)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let reason = appState.installationReadOnlyReason {
                    Label(reason, systemImage: "lock.shield")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Cisco.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                }
                if !wizardSearch.isEmpty, wizardGroups.isEmpty, !policyDestinationsVisible {
                    Text("No setup areas match “\(wizardSearch)”.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                ForEach(wizardGroups, id: \.title) { group in
                    VStack(alignment: .leading, spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(group.title).font(.title3.weight(.semibold))
                                .accessibilityAddTraits(.isHeader)
                            if !group.caption.isEmpty {
                                Text(group.caption).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12)], spacing: 12) {
                            ForEach(group.wizards) { wizard in
                                wizardTile(wizard)
                            }
                        }
                    }
                }
                if policyDestinationsVisible {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Policy and Runtime").font(.title3.weight(.semibold))
                            .accessibilityAddTraits(.isHeader)
                        HStack {
                            if destinationMatches(Self.routingDestination) {
                                Button(Self.routingDestination) { appState.selectedPanel = .routing }
                            }
                            if destinationMatches(Self.runtimeControlsDestination) {
                                Button(Self.runtimeControlsDestination) { showRuntimeControls = true }
                            }
                            if destinationMatches(Self.substrateDestination) {
                                Button(Self.substrateDestination) { appState.selectedPanel = .substrate }
                            }
                        }
                        .disabled(!Runtime1010Features.supported(appState.installedRuntimeVersion))
                        if destinationMatches(Self.redactionDestination) {
                            Button { showRedactionPolicy = true } label: {
                                Label(Self.redactionDestination, systemImage: "eye.slash")
                            }
                            .disabled(appState.runtimeSetupCommands?.contains("redaction") != true)
                        }
                    }
                }

                Divider().padding(.vertical, 4)

                Text("Config Editor").font(.title3.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Text("Typed, sectioned config.yaml editor generated from the installed runtime's own catalog — new runtime settings appear here automatically. Changes are diff-reviewed, saved through the runtime's config writer, and queue a gateway restart.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ConfigEditorView()
            }
            .padding(16)
        }
        .searchable(text: $wizardSearch, prompt: "Search setup areas")
        .sheet(item: $activeWizard) { wizard in
            WizardSheet(wizard: wizard)
                .environment(appState)
        }
        .sheet(isPresented: $showRuntimeControls) {
            VStack {
                RuntimeFeaturesView(area: .controls).environment(appState)
                Button("Done") { showRuntimeControls = false }.padding(.bottom)
            }.frame(width: 850, height: 720)
        }
        .sheet(isPresented: $showRedactionPolicy) {
            RedactionPolicySheet().environment(appState)
        }
    }
}

// MARK: - Wizard sheet

struct WizardSheet: View {
    let wizard: WizardDefinition
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    @State private var values: [String: String] = [:]
    /// The values the form opened on (static defaults + live config), the
    /// baseline for fields that emit only when changed.
    @State private var seededValues: [String: String] = [:]
    /// What `sandbox doctor` said about this machine while the Sandbox form
    /// is open (the TUI's machine line under Install OpenShell).
    @State private var sandboxMachineNote = "Checking this machine… (defenseclaw sandbox doctor)"
    @State private var revealedSecrets: Set<String> = []
    @State private var phase: Phase = .form
    @State private var output = ""
    @State private var exitCode: Int32?
    @State private var confirmConnectorReplacement = false
    @State private var activeRunID: UUID?
    @State private var runningStep = "Applying…"

    private var displayedOutput: String {
        let live = activeRunID.flatMap { id in appState.activity.entries.first { $0.id == id }?.output } ?? ""
        return output + live
    }

    enum Phase { case form, review, running, done }

    /// The fields the installed runtime accepts (1.0.x additions hidden on
    /// older runtimes, legacy kinds there).
    private var effectiveFields: [WizardField] {
        TUIWizards.fields(of: wizard, runtimeMajor: TUIWizards.runtimeMajor(appState.installedRuntimeVersion))
    }

    private var visibleFields: [WizardField] {
        effectiveFields.filter { field in
            matches(field.visibleWhen)
                && matches(field.visibleWhen2)
                && matches(field.visibleWhen3)
        }
    }

    private func matches(_ condition: (key: String, equals: [String])?) -> Bool {
        guard let condition else { return true }
        let current = values[condition.key] ?? ""
        if condition.equals == ["*nonempty*"] { return !current.isEmpty }
        return condition.equals.contains(current)
    }

    /// tui/panels/setup.py apply_sandbox_machine_check: read `sandbox doctor
    /// --json` (read-only) as the Sandbox form opens; Install OpenShell
    /// follows the check unless the operator already changed it. A missing
    /// OpenShell pre-checks the install; a working one leaves the in-place
    /// upgrade (which restarts the gateway) off until the operator turns it on.
    private func checkSandboxMachine() {
        Task {
            let result = await appState.runCommand(
                title: "Sandbox machine check", arguments: ["sandbox", "doctor", "--json"],
                mutation: false, category: "info", origin: "Setup"
            )
            guard phase == .form, let check = TUIWizards.sandboxMachineCheck(from: result.output) else {
                sandboxMachineNote = "Could not check this machine; yes installs OpenShell with Homebrew."
                return
            }
            let release = check.release.isEmpty ? "OpenShell" : "OpenShell \(check.release)"
            if check.openshellNeeded {
                if values["install-openshell"] == seededValues["install-openshell"] {
                    values["install-openshell"] = "yes"
                    seededValues["install-openshell"] = "yes"
                }
                sandboxMachineNote = "OpenShell is missing: yes installs \(release) with Homebrew."
            } else if check.openshellUpgrade {
                sandboxMachineNote = "OpenShell works; yes upgrades it in place to \(release) (Homebrew), only while no MicroVM sandbox runs, and restarts the gateway."
            } else {
                sandboxMachineNote = "OpenShell is installed; setup configures it. Yes would reinstall it with Homebrew."
            }
        }
    }

    /// The exact CLI invocation, shown verbatim in review (parity requirement);
    /// the rules live in TUIWizards.genericArguments so they are unit-tested.
    private func buildArguments(maskSecrets: Bool) -> [String] {
        TUIWizards.genericArguments(for: wizard, values: values, seeded: seededValues, visibleFields: visibleFields)
    }

    private func buildCommands(maskSecrets: Bool) -> [[String]] {
        if let commandBuilder = wizard.commandBuilder {
            return commandBuilder(values, maskSecrets)
        }
        return [buildArguments(maskSecrets: maskSecrets)]
    }

    private var cliCommands: [[String]] { buildCommands(maskSecrets: false) }

    private var commandEnvironment: [String: String] {
        let visibleKeys = Set(visibleFields.map(\.key))
        let scopedValues = values.filter { visibleKeys.contains($0.key) }
        return wizard.secretEnvironment?(scopedValues) ?? [:]
    }

    private var validationMessage: String? {
        if let message = wizard.validation?(values) { return message }
        return SetupSecretTransportPolicy.validationMessage(
            wizard: wizard,
            values: values,
            visibleFields: visibleFields
        )
    }

    private var replacesConnectorRoster: Bool {
        wizard.id == "connector"
            && (values["action"] == "batch"
                || (values["action"] == "setup" && values["replace"] == "yes"))
    }

    /// TUI setup.py: the connector wizard's Guardrail mode seeds from the
    /// chosen connector's effective mode (its override, else guardrail.mode),
    /// or the global mode for batch, so an untouched apply keeps the live
    /// posture rather than downgrading an action-mode connector to observe.
    private func seedConnectorGuardrailMode() {
        let connector = values["action"] == "batch" ? "" : (values["connector"] ?? "")
        let mode = appState.config.effectiveGuardrailMode(for: connector).lowercased()
        values["mode"] = ["observe", "action"].contains(mode) ? mode : "observe"
    }

    private var displayCommand: String {
        let commands = buildCommands(maskSecrets: true)
        guard !commands.isEmpty else { return "(no changes selected — nothing to apply)" }
        return commands.enumerated()
            .map { index, command in
                let environment = index == 0
                    ? commandEnvironment.keys.sorted().map { "\($0)=••••••" }
                    : []
                return (environment + ["defenseclaw"] + command).joined(separator: " ")
            }
            .joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: wizard.icon).foregroundStyle(Cisco.blue)
                Text("Setup: \(wizard.title)").font(.headline)
                Spacer()
                DCInspectorCloseButton { dismiss() }
                    .help("Close")
                    .accessibilityLabel("Close")
            }
            Text(wizard.blurb).font(.caption).foregroundStyle(.secondary)

            switch phase {
            case .form: formBody
            case .review: reviewBody
            case .running, .done: runBody
            }
        }
        .padding(18)
        .frame(width: wizard.id == "sandbox" ? 640 : 560, height: wizard.id == "sandbox" ? 640 : 480)
        .onAppear {
            for field in effectiveFields where values[field.key] == nil {
                values[field.key] = field.defaultValue
            }
            // Live-config prefill outranks static defaults (never downgrade
            // current posture on an untouched apply).
            if let liveDefaults = wizard.liveDefaults {
                for (key, value) in liveDefaults(appState.config.raw) where !value.isEmpty {
                    values[key] = value
                }
            }
            // TUI parity (1.0.7): the connector wizard preselects
            // config.active_connector() — guardrail.connector, else the
            // roster (claw.mode when listed, else its first name), else
            // claw.mode — and nothing when no connector is configured.
            if wizard.id == "connector" {
                let configured = appState.config.activeConnector
                if TUIWizards.connectors.contains(configured) { values["connector"] = configured }
                seedConnectorGuardrailMode()
            }
            seededValues = values
            if wizard.interactiveOnly { phase = .review } // nothing to fill in
            if wizard.id == "sandbox" { checkSandboxMachine() }
        }
        .onChange(of: wizard.id == "connector" ? "\(values["action"] ?? "")/\(values["connector"] ?? "")" : "") { _, driver in
            // TUI rebuilders: a new Connector/Action re-seeds the Guardrail
            // mode instead of carrying a prior connector's mode along.
            if !driver.isEmpty { seedConnectorGuardrailMode() }
        }
        .alert("Replace the connector roster?", isPresented: $confirmConnectorReplacement) {
            Button("Cancel", role: .cancel) {}
            Button("Replace Connectors", role: .destructive) { apply() }
        } message: {
            Text("This removes the other configured connectors from the active DefenseClaw roster. Their local agent files may remain installed until separately removed.")
        }
    }

    private var formBody: some View {
        VStack(alignment: .leading) {
            Form {
                ForEach(visibleFields) { field in
                    fieldRow(field)
                    if !field.help.isEmpty {
                        Text(field.help).font(.caption2).foregroundStyle(.secondary)
                    }
                    if wizard.id == "sandbox", field.key == "install-openshell" {
                        Text(sandboxMachineNote).font(.caption2).foregroundStyle(Cisco.orange)
                    }
                }
            }
            .formStyle(.grouped)
            if let validationMessage {
                Label(validationMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(Cisco.red)
            }
            Spacer()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Review") { phase = .review }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .tint(Cisco.blue)
                    .disabled(validationMessage != nil)
            }
        }
    }

    @ViewBuilder
    private func fieldRow(_ field: WizardField) -> some View {
        let binding = Binding(
            get: { values[field.key] ?? "" },
            set: { values[field.key] = $0 }
        )
        switch field.kind {
        case .text(let placeholder):
            TextField(field.label, text: binding, prompt: Text(placeholder))
        case .secure(let placeholder):
            HStack {
                if revealedSecrets.contains(field.key) {
                    TextField(field.label, text: binding, prompt: Text(placeholder))
                } else {
                    SecureField(field.label, text: binding, prompt: Text(placeholder))
                }
                Button {
                    if revealedSecrets.contains(field.key) { revealedSecrets.remove(field.key) }
                    else { revealedSecrets.insert(field.key) }
                } label: {
                    Image(systemName: revealedSecrets.contains(field.key) ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .help("Toggle secret visibility")
                .accessibilityLabel(revealedSecrets.contains(field.key) ? "Hide \(field.label)" : "Show \(field.label)")
            }
        case .choice(let options):
            // A configured value outside the catalog (a custom scanner
            // policy, a retired provider) stays selectable so an untouched
            // Run keeps it, as the TUI prepends it to the choices.
            // The entry comes from the value the form opened on (the TUI
            // builds its choices once), so it survives browsing the catalog.
            let opened = seededValues[field.key] ?? values[field.key] ?? ""
            let choices = opened.isEmpty || options.contains(opened) ? options : [opened] + options
            Picker(field.label, selection: binding) {
                ForEach(choices, id: \.self) { Text($0).tag($0) }
            }
        case .bool, .flagOnly:
            Toggle(field.label, isOn: Binding(
                get: { (values[field.key] ?? "") == "yes" },
                set: { values[field.key] = $0 ? "yes" : "no" }
            ))
        }
    }

    private var reviewBody: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Review").font(.subheadline.weight(.semibold))
            Text(wizard.interactiveOnly
                 ? "This subcommand is an interactive terminal wizard (it takes no flags). Copy it and run it in your terminal:"
                 : "These commands will run in order. Processing stops if a command fails:")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(displayCommand)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Cisco.surfacePanel, in: RoundedRectangle(cornerRadius: 8))
            if replacesConnectorRoster {
                Label(
                    "This command replaces the active connector roster. Use normal Setup to add a connector without removing its peers.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.caption)
                .foregroundStyle(Cisco.red)
            }
            KeyValueGrid(pairs: visibleFields.compactMap { field in
                let value = values[field.key] ?? ""
                guard !value.isEmpty else { return nil }
                if case .secure = field.kind { return (field.label, "••••••") }
                return (field.label, value)
            })
            Spacer()
            HStack {
                if !wizard.interactiveOnly {
                    Button("Back") { phase = .form }
                }
                Spacer()
                Button("Cancel") { dismiss() }
                if wizard.interactiveOnly {
                    Button("Copy Command") {
                        let command = buildCommands(maskSecrets: false).first ?? wizard.baseArgs
                        copyToPasteboard((["defenseclaw"] + command).joined(separator: " "))
                        dismiss()
                    }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .tint(Cisco.blue)
                } else {
                    if replacesConnectorRoster {
                        Button("Replace Connectors", role: .destructive) {
                            confirmConnectorReplacement = true
                        }
                        .keyboardShortcut(.defaultAction)
                    } else {
                        Button("Apply") { apply() }
                            .keyboardShortcut(.defaultAction)
                            .buttonStyle(.borderedProminent)
                            .tint(Cisco.blue)
                    }
                }
            }
        }
    }

    private var runBody: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                if phase == .running {
                    ProgressView().controlSize(.small)
                    Text(runningStep).font(.subheadline)
                } else if exitCode == 0 {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Cisco.green)
                    Text("Applied successfully").font(.subheadline.weight(.semibold))
                } else {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(Cisco.red)
                    Text("Failed (exit \(exitCode ?? -1))").font(.subheadline.weight(.semibold))
                }
            }
            ScrollView {
                Text(displayedOutput.isEmpty ? "…" : displayedOutput)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Cisco.surfacePanel, in: RoundedRectangle(cornerRadius: 8))
            Spacer()
            HStack {
                Spacer()
                Button(phase == .done ? "Close" : "Dismiss") {
                    dismiss()
                    if exitCode == 0 { appState.reloadConfig() }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
    }

    private func apply() {
        phase = .running
        output = ""
        if let validationMessage {
            output = "Setup blocked: \(validationMessage)"
            exitCode = 1
            phase = .done
            return
        }
        Task {
            let commands = cliCommands
            guard !commands.isEmpty else {
                output = "Nothing to apply."
                exitCode = 0
                phase = .done
                return
            }
            var finalCode: Int32 = 0
            for (index, arguments) in commands.enumerated() {
                if commands.count > 1 {
                    output += "$ defenseclaw \(arguments.joined(separator: " "))\n"
                }
                let secret = index == 0 ? wizard.secretInputField.flatMap { key in
                    visibleFields.contains(where: { $0.key == key }) ? values[key] : nil
                } : nil
                let runID = UUID()
                activeRunID = runID
                let stepTitle: String
                if wizard.id == "sandbox" {
                    if arguments == ["sandbox", "doctor"] {
                        stepTitle = "Check sandbox readiness"
                    } else if arguments.prefix(3) == ["sandbox", "image", "build"] {
                        stepTitle = "Build agent images"
                    } else {
                        stepTitle = "Set up OpenShell"
                    }
                } else {
                    stepTitle = wizard.title
                }
                runningStep = "Step \(index + 1) of \(commands.count): \(stepTitle)"
                let result = await appState.runCommand(
                    runID: runID,
                    title: stepTitle,
                    binary: "defenseclaw",
                    arguments: arguments,
                    standardInput: secret,
                    environment: index == 0 ? commandEnvironment : [:],
                    mutation: arguments != ["sandbox", "doctor"],
                    category: "setup",
                    origin: "Setup",
                    refreshOnSuccess: true
                )
                let recordedOutput = appState.activity.entries.first(where: { $0.id == runID })?.output
                output += recordedOutput ?? result.output
                if !output.hasSuffix("\n") { output += "\n" }
                activeRunID = nil
                finalCode = result.exitCode
                if !result.succeeded {
                    // Cancellation or truncated output cannot report success,
                    // even when the direct process happened to exit zero.
                    if finalCode == 0 { finalCode = 1 }
                    break
                }
            }
            exitCode = finalCode
            phase = .done
        }
    }

}

// MARK: - Config editor

/// Sectioned typed config editor (TUI Setup config sections parity): a
/// section list, kind-aware field controls with validation, a diff-review
/// save sheet with masked secrets, and a queued-gateway-restart banner.
/// Writes go through the installed runtime's apply_config_field (see applyScript).
struct ConfigEditorView: View {
    @Environment(AppState.self) private var appState
    @State private var selectedSection: String? = "General"
    @State private var original: [String: String] = [:]
    @State private var edited: [String: String] = [:]
    /// Draft keys another writer changed on disk while the draft was open
    /// (GAP-0342).
    @State private var diskChangedKeys: Set<String> = []
    @State private var showDiff = false
    @State private var status: String?
    @State private var statusOK = true
    @State private var restartQueued = false
    @State private var saving = false
    /// Sections dumped from the installed runtime's own catalog — new
    /// runtime features appear here on upgrade with no Mac code changes.
    @State private var dynamicSections: [ConfigEditorSection]?
    @State private var uncatalogued: ConfigEditorSection?
    @State private var catalogSource = "loading…"
    @State private var fieldSearch = ""

    private var sections: [ConfigEditorSection] {
        var all = dynamicSections
            ?? ConfigEditorCatalog.sections(activeConnectors: appState.activeConnectorNames, config: appState.config.raw)
        if let uncatalogued { all.append(uncatalogued) }
        return all
    }

    /// Fields matching the cross-section search, with their section names.
    private var searchMatches: [(section: String, field: ConfigEditorField)] {
        let query = fieldSearch.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return [] }
        return sections.flatMap { section in
            section.fields.filter { field in
                field.interactive &&
                "\(field.label) \(field.key) \(field.hint)".localizedCaseInsensitiveContains(query)
            }.map { (section.name, $0) }
        }
    }

    private var currentSection: ConfigEditorSection? {
        sections.first { $0.name == selectedSection }
    }

    /// Every changed key across all sections, in catalog order.
    private var diffEntries: [ConfigDiffEntry] {
        sections.flatMap(\.fields).compactMap { field in
            guard field.interactive, let after = edited[field.key],
                  after != (original[field.key] ?? "") else { return nil }
            return ConfigDiffEntry(
                key: field.key,
                before: original[field.key] ?? "",
                after: after,
                secret: field.secret,
                diskChanged: diskChangedKeys.contains(field.key)
            )
        }
    }

    /// First validation error among the changed fields (blocks Review & Save).
    private var firstValidationError: String? {
        for field in sections.flatMap(\.fields) where field.interactive {
            guard let value = edited[field.key], value != (original[field.key] ?? "") else { continue }
            let result = ConfigFieldValidation.validate(field, value: value)
            if result.isError { return "\(field.label): \(result.message)" }
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if restartQueued {
                HStack(spacing: 8) {
                    Label("Config saved — restart queued. Changes take effect after the gateway restarts.",
                          systemImage: "clock.arrow.circlepath")
                        .font(.caption)
                        .foregroundStyle(Cisco.orange)
                    Button("Restart Gateway Now") { restartGateway() }
                        .controlSize(.small)
                        .disabled(!appState.installationMutationsAllowed)
                    Button("Dismiss") { restartQueued = false }
                        .controlSize(.small)
                        .buttonStyle(.borderless)
                    Spacer()
                }
                .padding(8)
                .background(Cisco.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            }
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Search all settings (label, key, or hint)", text: $fieldSearch)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 380)
                if !fieldSearch.isEmpty {
                    Button("Clear") { fieldSearch = "" }
                        .controlSize(.small)
                }
                Spacer()
                Text(catalogSource)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                Button {
                    loadCatalog()
                } label: {
                    Label("Reload Catalog", systemImage: "arrow.clockwise")
                }
                .controlSize(.small)
                .help("Re-dump the section catalog from the installed runtime")
            }
            if fieldSearch.isEmpty {
                HStack(alignment: .top, spacing: 0) {
                    List(sections, selection: $selectedSection) { section in
                        HStack {
                            Text(section.name)
                            Spacer()
                            if sectionHasEdits(section) {
                                Circle().fill(Cisco.orange).frame(width: 6, height: 6)
                            }
                        }
                        .tag(section.name)
                    }
                    .listStyle(.sidebar)
                    .frame(width: 190)
                    Divider()
                    sectionForm
                }
                // Embedded in the Setup tab's ScrollView, so the sidebar List
                // needs an explicit height or it collapses to zero.
                .frame(height: 520)
            } else {
                // Cross-section search results as a flat list.
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        if searchMatches.isEmpty {
                            Text("No settings match “\(fieldSearch)”.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.top, 12)
                        }
                        ForEach(Array(searchMatches.enumerated()), id: \.offset) { _, match in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(match.section)
                                    .font(.caption2)
                                    .foregroundStyle(Cisco.blue)
                                    .frame(width: 130, alignment: .leading)
                                    .lineLimit(1)
                                fieldRow(match.field)
                            }
                        }
                    }
                    .padding(.trailing, 8)
                }
                .frame(height: 520)
            }
            HStack {
                if let error = firstValidationError {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(Cisco.red)
                } else if let status {
                    Label(status, systemImage: statusOK ? "checkmark.circle" : "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(statusOK ? Cisco.green : Cisco.red)
                }
                if !diskChangedKeys.isEmpty {
                    Label("config.yaml changed on disk; Review marks the saved values this draft replaces",
                          systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(Cisco.orange)
                }
                Spacer()
                Button("Revert") { edited = [:]; diskChangedKeys = []; status = nil }
                    .disabled(diffEntries.isEmpty)
                Button("Review \(diffEntries.count) Change\(diffEntries.count == 1 ? "" : "s")…") {
                    showDiff = true
                }
                .buttonStyle(.borderedProminent)
                .tint(Cisco.blue)
                .disabled(
                    !appState.installationMutationsAllowed
                        || diffEntries.isEmpty
                        || firstValidationError != nil
                        || saving
                )
                .help("Review the pending config changes before saving (writes config.yaml via the DefenseClaw runtime)")
            }
        }
        .task { loadCatalog() }
        .onReceive(NotificationCenter.default.publisher(for: .dcRefreshPanel)) { _ in
            loadCatalog()
        }
        // The config changed on disk under the open editor (the pulse's
        // reload): rebase the draft onto the new generation.
        .onChange(of: appState.configDiskGeneration) { _, _ in loadCatalog() }
        .sheet(isPresented: $showDiff) {
            ConfigDiffSheet(entries: diffEntries, saving: saving, queuesRestart: saveQueuesRestart) { save in
                if save { applyChanges() } else { showDiff = false }
            }
        }
    }

    @ViewBuilder
    private var sectionForm: some View {
        if let section = currentSection {
            VStack(alignment: .leading, spacing: 6) {
                Text(section.summary).font(.caption).foregroundStyle(.secondary)
                if !section.help.isEmpty {
                    Text(section.help).font(.caption2).foregroundStyle(.tertiary)
                }
                Divider()
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(section.fields) { field in
                            fieldRow(field)
                        }
                    }
                    .padding(.trailing, 8)
                }
            }
            .padding(.leading, 12)
        } else {
            DCEmptyState(title: "Select a section", message: "", systemImage: "slider.horizontal.3")
        }
    }

    @ViewBuilder
    private func fieldRow(_ field: ConfigEditorField) -> some View {
        if field.kind == .header {
            HStack {
                Text(field.label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Cisco.blue)
                if !headerDisplayValue(field).isEmpty {
                    Text(headerDisplayValue(field))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.top, 6)
        } else {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(field.label)
                    .font(.callout)
                    .frame(width: 210, alignment: .leading)
                    .help(field.key)
                fieldControl(field)
                    .disabled(!appState.installationMutationsAllowed)
                Spacer(minLength: 0)
            }
            .help(field.hint)
            let value = currentValue(field.key)
            let validation = ConfigFieldValidation.validate(field, value: value)
            if !validation.severity.isEmpty, value != (original[field.key] ?? "") {
                Text(validation.message)
                    .font(.caption2)
                    .foregroundStyle(validation.isError ? Cisco.red : Cisco.orange)
                    .padding(.leading, 220)
            }
        }
    }

    @ViewBuilder
    private func fieldControl(_ field: ConfigEditorField) -> some View {
        switch field.kind {
        case .bool:
            Toggle("", isOn: Binding(
                get: { currentValue(field.key) == "true" },
                set: { edited[field.key] = $0 ? "true" : "false" }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .labelsHidden()
        case .choice:
            Picker("", selection: Binding(
                get: { currentValue(field.key) },
                set: { edited[field.key] = $0 }
            )) {
                ForEach(field.options, id: \.self) { option in
                    Text(option.isEmpty ? "(inherit)" : option).tag(option)
                }
                // Keep an off-catalog current value selectable rather than
                // silently coercing it.
                if !field.options.contains(currentValue(field.key)) {
                    Text(currentValue(field.key).isEmpty ? "(unset)" : currentValue(field.key))
                        .tag(currentValue(field.key))
                }
            }
            .labelsHidden()
            .frame(maxWidth: 260, alignment: .leading)
        case .password:
            SecureField("(unchanged)", text: Binding(
                get: { edited[field.key] ?? "" },
                set: { edited[field.key] = $0 }
            ))
            .textFieldStyle(.roundedBorder)
            .frame(maxWidth: 260)
            .help("Value is write-only here; the stored secret is never displayed.")
        default:
            TextField("", text: Binding(
                get: { currentValue(field.key) },
                set: { edited[field.key] = $0 }
            ))
            .textFieldStyle(.roundedBorder)
            .font(.callout.monospaced())
            .frame(maxWidth: 320)
        }
    }

    // MARK: Data plumbing

    private func currentValue(_ key: String) -> String {
        edited[key] ?? original[key] ?? ""
    }

    private func headerDisplayValue(_ field: ConfigEditorField) -> String {
        if !field.headerValue.isEmpty { return field.headerValue }
        guard !field.key.isEmpty else { return "" }
        let value = original[field.key] ?? ""
        return value.isEmpty ? "(unset)" : value
    }

    private func sectionHasEdits(_ section: ConfigEditorSection) -> Bool {
        section.fields.contains { field in
            guard field.interactive, let after = edited[field.key] else { return false }
            return after != (original[field.key] ?? "")
        }
    }

    /// Load the section catalog + on-disk values. Prefers the runtime's own
    /// catalog (self-updating on runtime upgrades); falls back to the static
    /// built-in port. Secrets stay out of `original` (write-only fields) so
    /// they can never echo into the UI. Keys in config.yaml that neither
    /// catalog describes land in the "Other (uncatalogued)" section.
    private func loadCatalog() {
        Task {
            let installationGeneration = appState.installationGeneration
            let context = appState.installationContext
            let cli = appState.cli
            let cfg = await appState.configStore.reload()
            guard installationGeneration == appState.installationGeneration else { return }
            var values: [String: String] = [:]
            var active: [ConfigEditorSection]
            let freshDynamicSections: [ConfigEditorSection]?
            let freshCatalogSource: String
            if let dynamic = await DynamicConfigCatalog.load(
                using: cli,
                context: context
            ) {
                guard installationGeneration == appState.installationGeneration else { return }
                freshDynamicSections = dynamic.sections
                values = dynamic.values
                active = dynamic.sections
                let version = appState.installedRuntimeVersion.map { " \($0)" } ?? ""
                freshCatalogSource = "runtime catalog\(version) · \(dynamic.sections.count) sections"
            } else {
                guard installationGeneration == appState.installationGeneration else { return }
                freshDynamicSections = nil
                active = ConfigEditorCatalog.sections(activeConnectors: appState.activeConnectorNames, config: appState.config.raw)
                freshCatalogSource = "built-in catalog (runtime dump unavailable)"
                for field in active.flatMap(\.fields) where !field.key.isEmpty {
                    if field.kind == .password { continue }
                    values[field.key] = Self.displayValue(cfg.raw[field.key])
                }
            }
            let known = Set(active.flatMap(\.fields).map(\.key).filter { !$0.isEmpty })
            let freshUncatalogued: ConfigEditorSection?
            if let extra = DynamicConfigCatalog.uncataloguedSection(raw: cfg.raw, knownKeys: known) {
                freshUncatalogued = extra.section
                values.merge(extra.values) { current, _ in current }
            } else {
                freshUncatalogued = nil
            }
            guard installationGeneration == appState.installationGeneration else { return }
            dynamicSections = freshDynamicSections
            catalogSource = freshCatalogSource
            uncatalogued = freshUncatalogued
            // An open draft survives a reload (setup.py _rebase_config_draft):
            // edits still differing from disk are kept, with the fresh value
            // as their "before"; keys another writer changed are marked.
            let rebased = ConfigDraftRebase.rebase(
                original: original, edited: edited, diskChanged: diskChangedKeys, fresh: values
            )
            original = values
            edited = rebased.edited
            diskChangedKeys = rebased.diskChanged
            if !edited.isEmpty, status != nil { status = nil }
        }
    }

    /// config_diff.py save_label: a restart is offered only when a changed
    /// key is one the gateway reads once at start (Secure Client always).
    private var saveQueuesRestart: Bool {
        OperatorAssetLists.read(raw: appState.config.raw).secureClient
            || !ConfigRestartPolicy.restartRequired(diffEntries.map(\.key)).isEmpty
    }

    /// YAML node → editor display string (lists join with ", ", TUI _value()).
    private static func displayValue(_ node: YAMLNode?) -> String {
        switch node {
        case .scalar(let s): return s
        case .sequence(let items):
            return items.compactMap(\.string).joined(separator: ", ")
        default: return ""
        }
    }

    /// The TUI's exact save path: apply every changed key through the
    /// installed runtime's own `apply_config_field` (typed coercion, CSV
    /// lists, tristates, judge hook-connector list surgery) and `cfg.save()`.
    /// Changes travel as JSON on stdin — secrets never touch argv.
    private static let applyScript = """
    import json, sys
    from defenseclaw import config as dc_config
    from defenseclaw.tui.services.setup_state import apply_config_field
    changes = json.load(sys.stdin)
    cfg = dc_config.load()
    for key, value in changes.items():
        apply_config_field(cfg, key, str(value))
    cfg.save()
    print(f"applied {len(changes)} change(s) to config.yaml")
    """

    private var runtimePython: String {
        appState.installationContext.runtimePythonURL.path
    }

    private func applyChanges() {
        let entries = diffEntries
        guard !entries.isEmpty else { return }
        guard FileManager.default.isExecutableFile(atPath: runtimePython) else {
            showDiff = false
            status = "DefenseClaw runtime not found at \(appState.installationContext.venvURL.path) — cannot write config."
            statusOK = false
            return
        }
        saving = true
        let queuesRestart = saveQueuesRestart
        let payload = Dictionary(uniqueKeysWithValues: entries.map { ($0.key, $0.after) })
        guard let json = try? JSONSerialization.data(withJSONObject: payload),
              let stdin = String(data: json, encoding: .utf8) else {
            saving = false
            showDiff = false
            status = "Could not encode the pending changes."
            statusOK = false
            return
        }
        Task {
            let result = await appState.runCommand(
                title: "Save \(entries.count) config change\(entries.count == 1 ? "" : "s")",
                binary: runtimePython,
                arguments: ["-c", Self.applyScript],
                standardInput: stdin,
                category: "setup",
                origin: "Config editor",
                successEffects: [queuesRestart ? "config.yaml updated; gateway restart queued"
                                               : "config.yaml updated; the gateway applies the new generation"],
                refreshOnSuccess: true
            )
            saving = false
            showDiff = false
            if result.succeeded {
                status = "Saved \(entries.count) change\(entries.count == 1 ? "" : "s")" + (queuesRestart ? "; restart queued." : ".")
                statusOK = true
                restartQueued = queuesRestart
                appState.reloadConfig()
                loadCatalog()
            } else {
                // cfg.save() runs after all applies, so a failure means
                // nothing was written.
                status = "Save failed — no changes were written. \(result.output.suffix(160))"
                statusOK = false
            }
        }
    }

    private func restartGateway() {
        Task {
            _ = await appState.runCommand(
                title: "Restart gateway",
                binary: "defenseclaw-gateway",
                arguments: ["restart"],
                category: "daemon",
                origin: "Config editor",
                successEffects: ["Gateway restarted with the saved config"],
                refreshOnSuccess: true
            )
            restartQueued = false
        }
    }
}

/// The TUI's "Review Config Changes" modal: every pending key with
/// before/after (secrets masked), Cancel / Save and queue restart.
private struct ConfigDiffSheet: View {
    let entries: [ConfigDiffEntry]
    let saving: Bool
    /// A changed key the gateway reads once at start (or a Secure Client
    /// host): the save queues a restart.
    var queuesRestart = true
    let onDecision: (Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review Config Changes").font(.headline)
            if entries.isEmpty {
                Text("No pending changes.").font(.caption).foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(entries) { entry in
                            VStack(alignment: .leading, spacing: 2) {
                                Text((entry.secret ? "\(entry.key) (masked)" : entry.key)
                                     + (entry.diskChanged ? "  (changed on disk; saving replaces it)" : ""))
                                    .font(.caption.weight(.semibold).monospaced())
                                    .foregroundStyle(entry.diskChanged ? Cisco.orange : .primary)
                                Text("before: \(entry.secret ? "••••••" : displayTruncated(entry.before))")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Text("after:  \(entry.secret ? "••••••" : displayTruncated(entry.after))")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Cisco.green)
                            }
                        }
                    }
                }
                .frame(minHeight: 120, maxHeight: 320)
            }
            HStack {
                Spacer()
                Button("Cancel") { onDecision(false) }
                    .keyboardShortcut(.cancelAction)
                Button(saving ? "Saving…" : (queuesRestart ? "Save and queue restart" : "Save")) { onDecision(true) }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .tint(Cisco.green)
                    .disabled(entries.isEmpty || saving)
            }
        }
        .padding(16)
        .frame(width: 560)
    }

    private func displayTruncated(_ value: String) -> String {
        let display = value.isEmpty ? "(empty)" : value
        return display.count <= 72 ? display : String(display.prefix(71)) + "…"
    }
}
