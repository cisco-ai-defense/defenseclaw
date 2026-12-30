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

import AppKit

/// Observes the resident Skydive application. It has no signal for task activity.
@MainActor
final class SkydiveProcessMonitor {
    static let bundleIdentifier = "com.openai.sky.dive"

    private var observation: NSKeyValueObservation?
    private var observationID: UUID?
    private var onChange: (@MainActor (Bool) -> Void)?
    private var lastReported: Set<pid_t>?

    /// Reports initial presence immediately and later changes on the main actor.
    func start(onChange: @escaping @MainActor (Bool) -> Void) {
        stop()
        let id = UUID()
        observationID = id
        self.onChange = onChange
        // Workspace launch and quit notifications skip background applications.
        observation = NSWorkspace.shared.observe(\.runningApplications, options: [.new]) { [weak self] _, _ in
            Task { @MainActor [weak self] in
                guard let self, self.observationID == id else { return }
                self.refresh()
            }
        }
        refresh()
    }

    func stop() {
        observationID = nil
        observation?.invalidate()
        observation = nil
        onChange = nil
        lastReported = nil
    }

    /// Reads the current workspace snapshot before a caller uses the presence signal.
    func isApplicationRunning() -> Bool {
        runningApplications().contains { !$0.isTerminated }
    }

    private func runningApplications() -> [NSRunningApplication] {
        NSRunningApplication.runningApplications(withBundleIdentifier: Self.bundleIdentifier)
    }

    private func refresh() {
        // Workspace changes can arrive after a replacement process has already launched.
        let processes = Set(runningApplications().filter { !$0.isTerminated }.map(\.processIdentifier))
        guard lastReported != processes else { return }
        lastReported = processes
        onChange?(!processes.isEmpty)
    }
}
