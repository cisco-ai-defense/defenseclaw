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

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

import SwiftUI

struct PoliciesView: View {
    @Environment(AppState.self) private var appState
    @State private var snapshot: PolicyCatalogSnapshot?
    @State private var viewID = "posture"
    @State private var scope = "global"
    @State private var selection: String?
    @State private var search = ""
    @State private var loading = false
    @State private var running = false
    @State private var error: String?
    @State private var output = ""
    @State private var pending: PolicyCatalogAction?
    @State private var acknowledgeWeaker = false
    @State private var loadedGeneration = -1
    @State private var loadedSignature = ""

    private var catalog: PolicyCatalogView? { snapshot?.view(viewID, scope: scope) }
    private var rows: [PolicyCatalogRow] { catalog?.rows.filter { $0.matches(search) } ?? [] }
    private var selected: PolicyCatalogRow? { rows.first { $0.id == selection } }
    private var current: Bool {
        loadedGeneration == appState.installationGeneration
            && loadedSignature == appState.installationContext.diskSignature && error == nil
            && catalog?.error.isEmpty == true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Picker("View", selection: $viewID) {
                    ForEach(Array(zip(PolicyCatalogView.identifiers, PolicyCatalogView.titles)), id: \.0) { id, title in
                        Text(title).tag(id)
                    }
                }.frame(maxWidth: 300)
                if ["optin", "steering", "families"].contains(viewID) {
                    Picker("Scope", selection: $scope) {
                        ForEach(snapshot?.scopes ?? ["global"], id: \.self) { Text($0).tag($0) }
                    }.frame(maxWidth: 240)
                }
                Spacer()
                if loading { ProgressView().controlSize(.small) }
                Button("Refresh") { Task { await load() } }.disabled(loading || running)
            }
            Text(caption).font(.caption).foregroundStyle(.secondary)
            if let message = error ?? catalog?.error, !message.isEmpty {
                Label(message, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(Cisco.orange).textSelection(.enabled)
            }
            if let catalog, !catalog.status.isEmpty {
                HStack {
                    Text(catalog.status).font(.callout)
                    Spacer()
                    ForEach(catalog.actions.filter(\.allowed)) { action in
                        Button(action.title + "…") { review(action) }
                            .disabled(running || loading || !current || !appState.installationMutationsAllowed)
                    }
                }
            }
            if rows.isEmpty {
                DCEmptyState(title: loading ? "Loading policies" : (search.isEmpty ? "No rows" : "No matching rows"),
                             message: catalog?.empty ?? "The policy catalog has not been loaded. Refresh to retry.",
                             systemImage: "shield.lefthalf.filled")
            } else {
                // Use a native selectable table and keep all runtime columns in its
                // summary. The detail exposes untruncated values and consequences.
                Table(rows, selection: $selection) {
                    TableColumn("Name / scope") { row in
                        Text(row.cells.prefix(2).joined(separator: " ")).font(.callout.weight(.medium))
                            .truncationMode(.middle)  // a long name still shows its state
                    }.width(min: 160, ideal: 220)
                    TableColumn("Effective settings") { row in
                        Text(summary(row)).font(.dcCell).lineLimit(1)
                    }
                }
            }
            if !output.isEmpty {
                DisclosureGroup("Last command output (also in Activity)") {
                    ScrollView { Text(output).font(.caption.monospaced()).textSelection(.enabled) }
                        .frame(maxHeight: 150)
                }
            }
        }
        .padding(16)
        // Keep the controls at the top while the catalog loads.
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        // Same right-hand detail pane as Alerts, Audit and Logs: labeled
        // settings, the row's actions, then the runtime's full explanation.
        .dcInspector(isPresented: Binding(
            get: { selected != nil },
            set: { if !$0 { selection = nil } }
        )) {
            if let row = selected { policyInspector(row) }
        }
        .searchable(text: $search, prompt: "Search policy settings and details")
        .task(id: appState.installationGeneration) { await load() }
        .onReceive(NotificationCenter.default.publisher(for: .dcRefreshPanel)) { _ in Task { await load() } }
        .onChange(of: viewID) { _, _ in selection = nil }
        .onChange(of: scope) { _, _ in selection = nil }
        .sheet(item: $pending) { action in
            VStack(alignment: .leading, spacing: 16) {
                Text(action.title).font(.headline)
                ScrollView { Text(action.consequence).textSelection(.enabled) }.frame(maxHeight: 240)
                Text((["defenseclaw"] + action.arguments).map(ShellQuoting.quote).joined(separator: " "))
                    .font(.caption.monospaced()).textSelection(.enabled)
                if action.weaker {
                    Label("This reduces protection", systemImage: "exclamationmark.shield")
                        .foregroundStyle(Cisco.red)
                    Toggle("I understand and want to reduce protection", isOn: $acknowledgeWeaker)
                }
                HStack {
                    Button("Cancel") { pending = nil }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(action.mutation ? "Apply change" : "Validate") { execute(action) }
                        .disabled(!current || !action.allowed || running
                                  || (action.weaker && !acknowledgeWeaker)
                                  || (action.mutation && !appState.installationMutationsAllowed))
                }
            }.padding(20).frame(width: 560)
        }
    }

    private func policyInspector(_ row: PolicyCatalogRow) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                DCInspectorHeader(row.cells.prefix(2).joined(separator: " "), onClose: { selection = nil })
                KeyValueGrid(pairs: zip(catalog?.columns ?? [], row.cells).map { ($0, $1) }.filter { !$0.1.isEmpty })
                let groups = actionGroups(row)
                if !groups.isEmpty {
                    Divider()
                    DCInspectorSectionTitle("Actions")
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(groups, id: \.self) { group in
                            Menu(group) {
                                ForEach(row.actions.filter { $0.group == group && $0.allowed }) { action in
                                    Button(action.title) { review(action) }
                                        .disabled(action.mutation && !appState.installationMutationsAllowed)
                                }
                            }
                            .fixedSize()
                        }
                    }
                    .disabled(running || loading || !current)
                }
                if !row.detail.isEmpty {
                    Divider()
                    DCInspectorSectionTitle("Details")
                    Text(row.detail)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(12)
        }
    }

    private var caption: String {
        switch viewID {
        case "policies": "The active policy uses global guardrail levels; inactive policy changes take effect on activation."
        case "steering": "Steering tells a blocked agent why, and what to do instead. It never changes what is blocked."
        default: "Levels apply to tool calls, prompts, completions and LLM traffic, including inherited values."
        }
    }

    private func review(_ action: PolicyCatalogAction) {
        acknowledgeWeaker = false
        pending = action
    }

    private func summary(_ row: PolicyCatalogRow) -> String {
        // A steering row leads with the text an agent is told; its ID and state are in the first column.
        zip(catalog?.columns ?? [], row.cells).dropFirst(viewID == "steering" ? 2 : 0)
            .map { "\($0): \($1)" }.joined(separator: " · ")
    }

    private func actionGroups(_ row: PolicyCatalogRow) -> [String] {
        var seen = Set<String>()
        return row.actions.map(\.group).filter { seen.insert($0).inserted }
    }

    private func load() async {
        guard !loading else { return }
        loading = true
        defer { loading = false }
        let generation = appState.installationGeneration
        let signature = appState.installationContext.diskSignature
        if loadedGeneration != generation {
            snapshot = nil
            selection = nil
            pending = nil
        }
        do {
            let fresh = try await PolicyCatalog.load(using: appState.cli)
            guard generation == appState.installationGeneration,
                  signature == appState.installationContext.diskSignature else { return }
            snapshot = fresh
            if !fresh.scopes.contains(scope) { scope = fresh.scopes.first ?? "global" }
            loadedGeneration = generation
            loadedSignature = signature
            error = nil
        } catch {
            guard generation == appState.installationGeneration else { return }
            self.error = error.localizedDescription
        }
    }

    private func execute(_ action: PolicyCatalogAction) {
        guard current, action.allowed, !running,
              !action.weaker || acknowledgeWeaker,
              !action.mutation || appState.installationMutationsAllowed else { return }
        pending = nil
        running = true
        Task {
            defer { running = false }
            if let validation = action.validationArguments {
                let checked = await appState.runCommand(title: "Validate selected rule pack", arguments: validation,
                                                        mutation: false, category: "policy", origin: "Policies")
                let payload = checked.output.data(using: .utf8).flatMap {
                    (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any]
                }
                guard checked.succeeded, payload?["valid"] as? Bool == true else {
                    output = "Rule pack was not changed because validation did not pass.\n" + checked.output
                    return
                }
            }
            guard current else {
                output = "The installation or policy changed during validation. Refresh and review the action again."
                return
            }
            let result = await appState.runCommand(title: action.title, arguments: action.arguments,
                                                  mutation: action.mutation, category: "policy", origin: "Policies",
                                                  refreshOnSuccess: action.mutation)
            output = result.output.isEmpty ? "Exit \(result.exitCode)" : result.output
            await load()
        }
    }
}
