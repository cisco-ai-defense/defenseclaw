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

import SwiftUI

struct SkydiveTaskControlView: View {
    @State private var status: SkydiveTaskControl.Status?
    @State private var stopResult: SkydiveTaskControl.StopResult?
    @State private var isStopping = false
    @State private var statusRevision = UUID()

    var body: some View {
        Group {
            LabeledContent("Stop control", value: statusText)
                .accessibilityIdentifier("skydive-task-status")
                .task { await pollStatus() }

            if status == .stopAvailable {
                Button("Request Skydive Stop", action: requestStop)
                    .disabled(isStopping)
                    .accessibilityIdentifier("skydive-end-task")
            }

            if status == .permissionRequired {
                Button("Enable Accessibility") {
                    Task.detached(priority: .userInitiated) { SkydiveTaskControl.requestAccessibility() }
                }
                .accessibilityIdentifier("skydive-enable-accessibility")
            }

            if let stopResult {
                LabeledContent("Last stop request", value: resultText(stopResult))
                    .accessibilityIdentifier("skydive-stop-result")
            }
        }
    }

    private var statusText: String {
        if isStopping { return "Requesting stop…" }
        return switch status {
        case .none: "Checking…"
        case .skydiveClosed: "Skydive is closed"
        case .permissionRequired: "Accessibility permission needed"
        case .stopDisabled: "Stop unavailable"
        case .stopAvailable: "Available"
        case .unavailable: "Availability unknown"
        }
    }

    private func resultText(_ result: SkydiveTaskControl.StopResult) -> String {
        switch result {
        case .requested: "Stop requested in Skydive."
        case .stopped: "Skydive accepted Stop."
        case .alreadyIdle: "Skydive is already idle."
        case .noStopAvailable: "Skydive’s Stop control is unavailable. No request was sent."
        case .unavailable: "Could not request Stop. Use Skydive’s own Stop control."
        }
    }

    private func pollStatus() async {
        while !Task.isCancelled {
            if !isStopping {
                let revision = statusRevision
                let check = Task.detached(priority: .utility) {
                    Task.isCancelled ? .unavailable : SkydiveTaskControl.status()
                }
                let current = await withTaskCancellationHandler {
                    await check.value
                } onCancel: {
                    check.cancel()
                }
                if !Task.isCancelled, revision == statusRevision { status = current }
            }
            do { try await Task.sleep(for: .seconds(1)) } catch { return }
        }
    }

    private func requestStop() {
        guard status == .stopAvailable, !isStopping else { return }
        isStopping = true
        statusRevision = UUID()
        stopResult = nil
        Task {
            stopResult = await Task.detached(priority: .userInitiated) {
                SkydiveTaskControl.requestStop()
            }.value
            status = nil
            isStopping = false
        }
    }
}
