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

/// Observes the signed Skydive application. Presence does not indicate task activity.
@MainActor
final class SkydiveProcessMonitor {
    struct CaptureAuthorization: Equatable {
        let process: SkydiveTaskControl.ProcessIdentity
        let verificationID: UUID
    }

    private var observation: NSKeyValueObservation?
    private var observationID: UUID?
    private var onChange: (@MainActor (Bool) -> Void)?
    private var observedProcess: SkydiveTaskControl.ProcessIdentity?
    private var verifiedProcess: SkydiveTaskControl.ProcessIdentity?
    private var verificationID: UUID?

    /// Reports presence once the live process has passed signature validation.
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
        refresh(initial: true)
    }

    func stop() {
        observationID = nil
        observation?.invalidate()
        observation = nil
        onChange = nil
        observedProcess = nil
        verifiedProcess = nil
        verificationID = nil
    }

    /// Rejects a stale verification before a caller captures or uploads a frame.
    func captureAuthorization() -> CaptureAuthorization? {
        guard let verifiedProcess, let verificationID, runningProcess() == verifiedProcess else { return nil }
        return CaptureAuthorization(process: verifiedProcess, verificationID: verificationID)
    }

    private func runningProcess() -> SkydiveTaskControl.ProcessIdentity? {
        let applications = SkydiveTaskControl.runningApplications()
        guard applications.count == 1 else { return nil }
        return SkydiveTaskControl.ProcessIdentity(applications[0])
    }

    private func refresh(initial: Bool = false) {
        let process = runningProcess()
        guard initial || process != observedProcess else { return }
        observedProcess = process
        verifiedProcess = nil
        let verification = UUID()
        verificationID = verification
        onChange?(false)
        guard let process else { return }

        Task { [weak self] in
            let trusted = await Task.detached(priority: .utility) { process.hasVendorSignature() }.value
            guard trusted, let self, verificationID == verification,
                  runningProcess() == process else { return }
            verifiedProcess = process
            onChange?(true)
        }
    }
}
