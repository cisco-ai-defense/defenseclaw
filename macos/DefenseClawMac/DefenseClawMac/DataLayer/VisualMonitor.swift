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
import Observation
import Security

@MainActor
@Observable
final class VisualMonitor {
    private(set) var active = false
    private(set) var busy = false
    private(set) var status = "Off"
    private(set) var inputTokens = 0
    private(set) var holdsDesktopOnMatch = false

    var holdingDesktop: Bool { desktopReviewIntent != nil }
    var isAutomatic: Bool { automaticSkydive != nil }
    var activeRules: [VisualJevRule] { rules }
    private var allowsCapture: Bool { !isAutomatic || automaticSkydive?() != nil }

    private let capture = VisualDisplayCapture()
    private var generation = UUID()
    private var captureRevision = UUID()
    private var displayID: CGDirectDisplayID?
    private var displayWatch: Task<Void, Never>?
    @ObservationIgnored private var stopTask: Task<Void, Never>?
    private var reviewWatch: Task<Void, Never>?
    private let clock = ContinuousClock()
    private var pending: (frame: VisualFrame, foregroundPID: pid_t)?
    private var submitted: VisualFrame?
    private var request: Task<Void, Never>?
    private var hasRetriedTransientFailure = false
    private var notifications: [NSObjectProtocol] = []
    private var rules: [VisualJevRule] = []
    private var key = ""
    private var previousMatches: Set<String> = []
    private var cancelledHold: (rules: Set<String>, displayID: CGDirectDisplayID, settlesAt: ContinuousClock.Instant)?
    private var cancellationClear: (rules: Set<String>, foregroundPID: pid_t, readyAt: ContinuousClock.Instant)?
    private var alert: ((String) -> Void)?
    private var automaticSkydive: (() -> SkydiveTaskControl.ProcessIdentity?)?
    private var onAutomaticResume: (() -> Void)?
    private var desktopReview: VisualMatchReview?
    private var desktopReviewIntent: AuthenticatedActionReviewLock?
    private var desktopCaptureBarrier: AuthenticatedActionReviewLock?
    private var resumingDesktopCapture = false

    private var externalForegroundApplication: NSRunningApplication? {
        guard let app = NSWorkspace.shared.frontmostApplication,
              app.processIdentifier != ProcessInfo.processInfo.processIdentifier else { return nil }
        return app
    }

    func previewDisplayUnderPointer() async throws -> (name: String, image: CGImage) {
        guard let display = VisualDisplayCapture.displayUnderPointer() else {
            throw PreviewError.noDisplay
        }
        let image = try await capture.preview(display: display)
        guard VisualDisplayCapture.displayUnderPointer()?.id == display.id else {
            throw PreviewError.displayChanged
        }
        return (display.name, image)
    }

    func start(
        rules: [VisualJevRule], key: String,
        holdDesktopOnMatch: Bool,
        automaticSkydive: (() -> SkydiveTaskControl.ProcessIdentity?)? = nil,
        onAutomaticResume: (() -> Void)? = nil,
        alert: @escaping (String) -> Void
    ) async {
        guard !active, !busy, !rules.isEmpty else { return }
        if let automaticSkydive, automaticSkydive() == nil { return }
        self.automaticSkydive = automaticSkydive
        self.onAutomaticResume = onAutomaticResume
        busy = true
        active = true
        generation = UUID()
        let session = generation
        self.key = key
        self.rules = rules
        self.alert = alert
        holdsDesktopOnMatch = holdDesktopOnMatch
        inputTokens = 0
        status = "Waiting for a display under the pointer"
        observeSessionEnd()
        reviewWatch = Task { [weak self, clock] in
            while !Task.isCancelled {
                do { try await clock.sleep(for: .milliseconds(300)) } catch { return }
                guard let self, self.generation == session else { return }
                if !self.holdingDesktop && AuthenticatedActionReviewLock.reviewPending() {
                    if self.isAutomatic {
                        await self.pauseCaptureForReview()
                        continue
                    }
                    self.reviewWatch = nil
                    await self.stop(message: "Screen Monitoring stopped for an action review.")
                    return
                }
            }
        }
        await followPointer(session: session)
        guard generation == session else { return }
        busy = false
        displayWatch = Task { [weak self, clock] in
            while !Task.isCancelled {
                do { try await clock.sleep(for: .milliseconds(300)) } catch { return }
                guard let self, self.generation == session else { return }
                await self.followPointer(session: session)
            }
        }
    }

    private enum PreviewError: LocalizedError {
        case noDisplay, displayChanged

        var errorDescription: String? {
            switch self {
            case .noDisplay: "Move the pointer onto a display and preview it again."
            case .displayChanged: "The pointer changed displays during preview. Preview the intended display again."
            }
        }
    }

    private func followPointer(session: UUID) async {
        guard generation == session, active, !holdingDesktop else { return }
        if !allowsCapture {
            await stop(message: "Off")
            return
        }
        if AuthenticatedActionReviewLock.reviewPending() {
            if isAutomatic {
                await pauseCaptureForReview()
            } else {
                await stop(message: "Screen Monitoring stopped for an action review.")
            }
            return
        }
        if resumingDesktopCapture && externalForegroundApplication == nil {
            status = "Desktop released. Waiting for another app to come to the foreground."
            return
        }
        let display = VisualDisplayCapture.displayUnderPointer()
        let changedDisplay = display?.id != displayID
        guard resumingDesktopCapture || changedDisplay else { return }
        resumingDesktopCapture = false
        captureRevision = UUID()
        let revision = captureRevision
        displayID = display?.id
        clearFrameWork()
        if changedDisplay { previousMatches = [] }
        if let display, let cancelledHold, display.id != cancelledHold.displayID {
            self.cancelledHold = nil
        }
        status = display.map { "Waiting for the first image from \($0.name)" }
            ?? "Waiting for a display under the pointer"
        await capture.stop()
        guard generation == session, captureRevision == revision, allowsCapture, let display else { return }
        do {
            try await capture.start(
                display: display,
                mayStart: { [weak self] in self?.allowsCapture == true }
            ) { [weak self] frame in
                guard let self, generation == session, captureRevision == revision, allowsCapture,
                      VisualDisplayCapture.displayUnderPointer()?.id == display.id else { return }
                receive(frame)
            } onError: { [weak self] _ in
                Task {
                    await self?.captureFailed(
                        display: display.id, session: session, revision: revision,
                        message: "macOS stopped providing images from the monitored display."
                    )
                }
            }
        } catch {
            await captureFailed(
                display: display.id, session: session, revision: revision,
                message: "Could not capture the display under the pointer. \(error.localizedDescription)"
            )
        }
    }

    func stopIfAutomaticAuthorizationEnded() async {
        guard isAutomatic, !allowsCapture, !holdingDesktop else { return }
        await stop(message: "Off")
    }

    private func captureFailed(display: CGDirectDisplayID, session: UUID, revision: UUID, message: String) async {
        guard generation == session, captureRevision == revision else { return }
        if isAutomatic && AuthenticatedActionReviewLock.reviewPending() {
            await pauseCaptureForReview()
        } else if VisualDisplayCapture.displayUnderPointer()?.id == display {
            await stop(message: message)
        } else {
            displayID = nil
            captureRevision = UUID()
            clearFrameWork()
        }
    }

    func stop() async {
        if holdingDesktop {
            desktopReview?.focus()
            return
        }
        await stop(message: "Off")
    }

    func waitForStop() async {
        await stopTask?.value
    }

    func stop(message: String) async {
        guard active else {
            await waitForStop()
            return
        }
        generation = UUID()
        captureRevision = UUID()
        displayID = nil
        displayWatch?.cancel()
        displayWatch = nil
        reviewWatch?.cancel()
        reviewWatch = nil
        desktopReview?.dismiss()
        desktopReview = nil
        desktopCaptureBarrier = nil
        desktopReviewIntent = nil
        active = false
        busy = true
        holdsDesktopOnMatch = false
        status = message
        clearFrameWork()
        hasRetriedTransientFailure = false
        key = ""
        rules = []
        alert = nil
        automaticSkydive = nil
        onAutomaticResume = nil
        resumingDesktopCapture = false
        previousMatches = []
        cancelledHold = nil
        let center = NSWorkspace.shared.notificationCenter
        notifications.forEach { center.removeObserver($0) }
        notifications = []
        let task = Task {
            await capture.stop()
            stopTask = nil
            busy = false
        }
        stopTask = task
        await task.value
    }

    private func clearFrameWork() {
        request?.cancel()
        request = nil
        pending = nil
        submitted = nil
        cancellationClear = nil
    }

    private func pauseCaptureForReview() async {
        status = "Screen Monitoring paused for an action review."
        guard displayID != nil else { return }
        captureRevision = UUID()
        displayID = nil
        clearFrameWork()
        await capture.stop()
    }

    private func observeSessionEnd() {
        let center = NSWorkspace.shared.notificationCenter
        let session = generation
        notifications = [
            NSWorkspace.sessionDidResignActiveNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.willSleepNotification,
        ].map { name in
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    guard let self, self.generation == session else { return }
                    await self.stop(message: "Stopped because the Mac session is no longer active.")
                }
            }
        }
    }

    private func receive(_ frame: VisualFrame) {
        guard active, !holdingDesktop else { return }
        guard let foregroundPID = externalForegroundApplication?.processIdentifier else {
            pending = nil
            cancellationClear = nil
            return
        }
        let changedFrame = !sameFrame(frame, submitted)
        if let clear = cancellationClear, changedFrame || clear.foregroundPID != foregroundPID {
            cancellationClear = nil
            // A single clear result can rearm once its frame has stayed current.
            if changedFrame, clear.foregroundPID == foregroundPID, clock.now >= clear.readyAt {
                cancelledHold?.rules.subtract(clear.rules)
            }
        }
        if let pending, pending.foregroundPID == foregroundPID, sameFrame(frame, pending.frame) { return }
        pending = changedFrame ? (frame, foregroundPID) : nil
        sendNext()
    }

    private func sameFrame(_ frame: VisualFrame, _ other: VisualFrame?) -> Bool {
        guard let other else { return false }
        return frame.width == other.width && frame.height == other.height && frame.rgba == other.rgba
    }

    private func sendNext() {
        guard active, !holdingDesktop, allowsCapture, request == nil, let pendingFrame = pending,
              let displayID, VisualDisplayCapture.displayUnderPointer()?.id == displayID,
              !AuthenticatedActionReviewLock.reviewPending() else { return }
        let (frame, foregroundPID) = pendingFrame
        guard externalForegroundApplication?.processIdentifier == foregroundPID else {
            pending = nil
            return
        }
        guard let image = frame.makeImage() else {
            pending = nil
            status = "Could not prepare this frame. Waiting for a change."
            return
        }
        let session = generation
        let revision = captureRevision
        let key = self.key
        let rules = self.rules
        pending = nil
        submitted = frame
        request = Task { [weak self] in
            do {
                let result = try await VisualJevClient().classify(image: image, rules: rules, apiKey: key) { [weak self] in
                    guard let self, active, !holdingDesktop, allowsCapture,
                          generation == session, captureRevision == revision,
                          externalForegroundApplication?.processIdentifier == foregroundPID,
                          VisualDisplayCapture.displayUnderPointer()?.id == displayID,
                          !AuthenticatedActionReviewLock.reviewPending() else { throw CancellationError() }
                }
                guard let self, !Task.isCancelled, generation == session, captureRevision == revision else { return }
                request = nil
                hasRetriedTransientFailure = false
                guard allowsCapture else { return }
                if AuthenticatedActionReviewLock.reviewPending() {
                    if isAutomatic {
                        await pauseCaptureForReview()
                    } else {
                        await stop(message: "Screen Monitoring stopped for an action review.")
                    }
                    return
                }
                guard VisualDisplayCapture.displayUnderPointer()?.id == displayID else {
                    inputTokens += result.inputTokens
                    return
                }
                guard externalForegroundApplication?.processIdentifier == foregroundPID else {
                    inputTokens += result.inputTokens
                    submitted = nil
                    sendNext()
                    return
                }
                let accepted = await apply(result, image: image, foregroundPID: foregroundPID)
                guard generation == session else { return }
                if accepted {
                    sendNext()
                } else {
                    await stop(message: "A rule matched, but DefenseClaw could not hold desktop clicks. Monitoring stopped.")
                }
            } catch {
                guard let self, !Task.isCancelled, generation == session, captureRevision == revision else { return }
                if !hasRetriedTransientFailure, Self.isTransientJevFailure(error) {
                    hasRetriedTransientFailure = true
                    status = "TypeSafe connection interrupted. Retrying once…"
                    // Keep the request slot during backoff so new frames can replace the queued image.
                    try? await clock.sleep(for: .seconds(1))
                    guard !Task.isCancelled, generation == session, captureRevision == revision else { return }
                    request = nil
                    submitted = nil
                    let currentForegroundPID = externalForegroundApplication?.processIdentifier
                    if pending?.foregroundPID != currentForegroundPID { pending = nil }
                    if pending == nil, currentForegroundPID == foregroundPID { pending = pendingFrame }
                    if pending == nil { status = "Waiting for a new display image" }
                    sendNext()
                    return
                }
                request = nil
                if isAutomatic, let jevError = error as? VisualJevError, case .reviewPending = jevError {
                    await pauseCaptureForReview()
                    return
                }
                if error is CancellationError {
                    submitted = nil
                    sendNext()
                    return
                }
                guard VisualDisplayCapture.displayUnderPointer()?.id == displayID else { return }
                await stop(message: "TypeSafe check failed. \(error.localizedDescription)")
            }
        }
    }

    private static func isTransientJevFailure(_ error: Error) -> Bool {
        switch error as? VisualJevError {
        case .timedOut, .connectionFailed: true
        default: false
        }
    }

    private func apply(_ result: VisualJevResult, image: CGImage, foregroundPID: pid_t) async -> Bool {
        inputTokens += result.inputTokens
        // A superseded frame must not trigger a hold or consume a newly matched rule.
        if holdsDesktopOnMatch, pending != nil { return true }
        let matches = Set(result.answers.compactMap { $0.value == .match ? $0.key : nil })
        let noMatches = Set(result.answers.compactMap { $0.value == .noMatch ? $0.key : nil })
        let newMatches = matches.subtracting(previousMatches).subtracting(cancelledHold?.rules ?? [])
        if let cancelledHold {
            let clearedRules = cancelledHold.rules.intersection(noMatches)
            if !clearedRules.isEmpty {
                let readyAt = max(cancelledHold.settlesAt, clock.now + .seconds(1))
                cancellationClear = (clearedRules, foregroundPID, readyAt)
            }
        }
        if !newMatches.isEmpty {
            let rules = newMatches.sorted().map { $0.replacingOccurrences(of: "rule_", with: "") }
            alert?("Rule \(rules.joined(separator: ", ")) matched the display under the pointer.")
        }
        previousMatches.subtract(noMatches)
        previousMatches.formUnion(matches)
        // Avoid changing visible UI for every upload, which would itself change the capture.
        if matches.isEmpty {
            status = result.answers.values.contains(.uncertain) ? "Uncertain" : "No rule matched"
        } else {
            let numbers = matches.sorted().map { $0.replacingOccurrences(of: "rule_", with: "") }
            status = "Matched rule \(numbers.joined(separator: ", "))"
        }
        if holdsDesktopOnMatch, !newMatches.isEmpty {
            return await showDesktopHold(for: newMatches, image: image)
        }
        return true
    }

    private func showDesktopHold(for matches: Set<String>, image: CGImage) async -> Bool {
        guard let intent = AuthenticatedActionReviewLock.acquire() else { return false }
        let session = generation
        let holdRevision = UUID()
        let conditions = rules.filter { matches.contains($0.id) }.map(\.prompt)
        desktopReviewIntent = intent
        captureRevision = holdRevision
        clearFrameWork()
        status = "Preparing desktop hold. Stopping capture and uploads…"
        await capture.stop()
        guard generation == session, captureRevision == holdRevision else { return false }
        // Wait off the main actor so cancellation can drain an existing capture or upload.
        let barrier = await Task.detached {
            withExtendedLifetime(intent) { AuthenticatedActionReviewLock.awaitCaptureQuiescence() }
        }.value
        guard generation == session, captureRevision == holdRevision, let barrier else { return false }
        desktopCaptureBarrier = barrier
        let returnApplication = externalForegroundApplication
        let review = VisualMatchReview(conditions: conditions, skydiveProcess: automaticSkydive?(), matchedImage: image) { [weak self] decision in
            Task {
                await self?.resolveDesktopHold(
                    decision, session: session, revision: holdRevision, returnTo: returnApplication, heldMatches: matches
                )
            }
        }
        guard review.show() else { return false }
        desktopReview = review
        status = "Foreground input held. Capture and uploads are paused."
        return true
    }

    private func resolveDesktopHold(
        _ decision: VisualMatchReview.Decision, session: UUID, revision: UUID,
        returnTo application: NSRunningApplication?, heldMatches: Set<String>
    ) async {
        guard generation == session, captureRevision == revision, let review = desktopReview else { return }
        switch decision {
        case .resume, .taskCancelled, .taskAlreadyIdle:
            let rearm = allowsCapture ? nil : onAutomaticResume
            let receipt = alert
            if decision != .resume, let displayID {
                let cancelledRules = heldMatches.union(cancelledHold?.rules ?? [])
                cancelledHold = (cancelledRules, displayID, clock.now + .seconds(3))
            }
            review.dismiss()
            desktopReview = nil
            desktopCaptureBarrier = nil
            desktopReviewIntent = nil
            resumingDesktopCapture = true
            if let application, !application.isTerminated {
                NSApp.yieldActivation(to: application)
                _ = application.activate(from: .current, options: [])
            }
            await followPointer(session: session)
            if decision == .taskCancelled {
                receipt?("Skydive accepted Stop. Desktop control returned.")
            } else if decision == .taskAlreadyIdle {
                receipt?("Skydive was already idle. Desktop control returned.")
            }
            rearm?()
        case .stop:
            await stop(message: "Off")
        case .unavailable:
            await stop(message: "Desktop hold became unavailable. Monitoring stopped.")
        }
    }
}

enum VisualMonitoringSetupError: LocalizedError {
    case settingsUnavailable, invalidRules, noActiveRules, missingKey, invalidKey, keychainUnavailable

    var errorDescription: String? {
        switch self {
        case .settingsUnavailable: "Screen Monitoring settings are unavailable during an active session."
        case .invalidRules: "Enter a condition for each rule. Use up to \(VisualJevClient.maximumRules) short conditions."
        case .noActiveRules: "Turn on at least one visual rule to start monitoring."
        case .missingKey: "Enter your TypeSafe API key."
        case .invalidKey: "Enter a valid TypeSafe API key."
        case .keychainUnavailable: "Could not use the TypeSafe key in macOS Keychain."
        }
    }
}

enum VisualJevKey {
    private static let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.cisco.defenseclaw.visual-jev",
        kSecAttrAccount as String: "typesafe-api-key",
    ]

    static func isValid(_ key: String) -> Bool {
        key.hasPrefix("apikey_") && key.utf8.count > "apikey_".utf8.count && key.utf8.count <= 1_024
            && key.utf8.allSatisfy { (0x21...0x7E).contains($0) }
    }

    static func read() throws -> String? {
        var attributes = query
        attributes[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        try check(status)
        return (value as? Data).flatMap { String(data: $0, encoding: .utf8) }
    }

    static func store(_ key: String) throws {
        let updates = [kSecValueData as String: Data(key.utf8)]
        let status = SecItemUpdate(query as CFDictionary, updates as CFDictionary)
        if status == errSecItemNotFound {
            try check(SecItemAdd(query.merging(updates) { _, new in new } as CFDictionary, nil))
        } else {
            try check(status)
        }
    }

    static func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }

    private static func check(_ status: OSStatus) throws {
        if status != errSecSuccess { throw CocoaError(.fileWriteNoPermission) }
    }
}
