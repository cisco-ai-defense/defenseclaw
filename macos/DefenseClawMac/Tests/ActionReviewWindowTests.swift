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

@main
@MainActor
struct ActionReviewWindowTests {
    static func main() async throws {
        try checkAuthenticatedActionReviewLock()
        _ = NSApplication.shared
        var decisions: [ActionReviewDecision] = []
        var closed = 0
        let review = ActionReviewWindow(onDecision: { decisions.append($0) }, onClose: { closed += 1 })
        let approve = control("approve", in: review)
        let cancel = control("cancel", in: review)
        let takeControl = control("take_control", in: review)
        let returnControl = control("return_control", in: review)

        review.render(update(.preparing, "starting"))
        precondition(approve.isHidden && cancel.isHidden)
        review.render(update(.pending, "pending"))
        precondition(approve.isEnabled && takeControl.isEnabled && returnControl.isHidden)
        precondition(!review.needsDesktopCover)
        takeControl.performClick(nil)
        approve.performClick(nil)
        precondition(decisions == [.init(action: .takeControl, revision: "pending")])

        let manual = try JSONDecoder().decode(ActionReviewUpdate.self, from: Data(
            #"{"state":"manual","message":"Operator control","revision":"manual","foregroundProcessID":42}"#.utf8
        ))
        precondition(manual.foregroundProcessID == 42)
        review.render(update(.manual, manual.revision))
        precondition(returnControl.isEnabled && approve.isHidden)
        returnControl.performClick(nil)
        precondition(decisions.last == .init(action: .returnControl, revision: "manual"))

        review.render(update(.pending, "pending"))
        precondition(!approve.isEnabled)
        review.render(update(.pending, "fresh"))
        approve.performClick(nil)
        approve.performClick(nil)
        precondition(decisions.count == 3 && decisions.last == .init(action: .approve, revision: "fresh"))

        review.render(update(.terminal, "complete"))
        precondition(closed == 1 && decisions.count == 3)
        review.endOfInput()
        _ = review.windowShouldClose(review.window)
        precondition(closed == 1 && decisions.count == 3)

        let resolved = ActionReviewWindow(onDecision: { decisions.append($0) }, onClose: { closed += 1 })
        resolved.render(update(.pending, "awaiting"))
        resolved.render(update(.terminal, "resolved"))
        resolved.render(update(.pending, "late"))
        control("approve", in: resolved).performClick(nil)
        precondition(closed == 2 && decisions.count == 3)

        let closing = ActionReviewWindow(onDecision: { decisions.append($0) }, onClose: { closed += 1 })
        closing.render(update(.stale, "stale"))
        precondition(control("approve", in: closing).isHidden && control("cancel", in: closing).isEnabled)
        _ = closing.windowShouldClose(closing.window)
        precondition(closed == 3 && decisions.last == .init(action: .cancel, revision: "stale"))

        let restricted = ActionReviewWindow(onDecision: { decisions.append($0) }, onClose: {})
        let confirmation = try JSONDecoder().decode(ActionReviewUpdate.self, from: Data(
            #"{"state":"pending","message":"Review checkout request","revision":"checkout","allowsTakeControl":false}"#.utf8
        ))
        restricted.render(confirmation)
        let restrictedTakeControl = control("take_control", in: restricted)
        precondition(restrictedTakeControl.isHidden && !restrictedTakeControl.isEnabled)
        precondition(control("approve", in: restricted).isEnabled && control("cancel", in: restricted).isEnabled)
        restrictedTakeControl.performClick(nil)
        control("approve", in: restricted).performClick(nil)
        precondition(decisions.count == 5 && decisions.last == .init(action: .approve, revision: "checkout"))

        checkDesktopCoverWindows()
        try await checkOperatorReview(reportsExplicitCancelOrigin: false)
        try await checkOperatorReview(reportsExplicitCancelOrigin: true)
        print("Action review window tests passed")
    }

    private static func checkDesktopCoverWindows() {
        let screens = [
            NSRect(x: 0, y: 0, width: 1440, height: 900),
            NSRect(x: -1024, y: -64, width: 1024, height: 768)
        ]
        for frame in screens {
            let cover = ActionReviewDesktopCover(frame: frame)
            precondition(cover.frame == frame && !cover.isVisible)
            precondition(!cover.canBecomeKey && !cover.canBecomeMain && !cover.ignoresMouseEvents)
            precondition(cover.contentView?.acceptsFirstMouse(for: nil) == true)
            precondition(cover.alphaValue >= 0.75 && cover.level == .modalPanel)
            precondition(cover.collectionBehavior.contains([.canJoinAllSpaces, .fullScreenAuxiliary]))
        }
        let hiddenWindow = NSWindow(contentRect: screens[0], styleMask: .titled, backing: .buffered, defer: false)
        let cover = DesktopReviewCover()
        precondition(!cover.show(under: hiddenWindow))
        cover.dismiss()
        precondition(!hiddenWindow.isVisible && hiddenWindow.level == .normal)
    }

    private static func checkOperatorReview(reportsExplicitCancelOrigin: Bool) async throws {
        var decisions: [ActionReviewDecision] = []
        var closed = 0
        let review = ActionReviewWindow(
            requiresOperatorAuthentication: true,
            reportsExplicitCancelOrigin: reportsExplicitCancelOrigin,
            onDecision: { decisions.append($0) },
            onClose: { closed += 1 }
        )
        let approve = control("approve", in: review)
        let cancel = control("cancel", in: review)
        precondition(cancel.title == (reportsExplicitCancelOrigin ? "Stop computer use" : "Cancel action"))
        precondition(cancel.keyEquivalent == (reportsExplicitCancelOrigin ? "" : "\u{1b}"))

        review.render(update(.pending, "missing-timeout"))
        precondition(decisions == [.init(action: .cancel, revision: "missing-timeout")])
        precondition(!approve.isEnabled && !review.needsDesktopCover)

        let initial = try JSONDecoder().decode(ActionReviewUpdate.self, from: Data(
            #"{"state":"pending","message":"Review checkout request","revision":"waiting","allowsTakeControl":true,"reviewTimeoutMilliseconds":50}"#.utf8
        ))
        review.render(initial)
        precondition(approve.isEnabled && cancel.isEnabled && review.needsDesktopCover)
        precondition(approve.accessibilityLabel() == "Authenticate to approve action")
        precondition(control("take_control", in: review).isHidden)
        var duplicate = initial
        duplicate.reviewTimeoutMilliseconds = 30_000
        review.render(duplicate)
        try await Task.sleep(for: .milliseconds(150))
        precondition(decisions.count == 2 && decisions.last == .init(action: .cancel, revision: "waiting"))
        precondition(!approve.isEnabled && !review.needsDesktopCover)

        review.render(.init(state: .pending, message: "Superseded", revision: "superseded", reviewTimeoutMilliseconds: 50))
        review.render(.init(state: .pending, message: "Current", revision: "current", reviewTimeoutMilliseconds: 30_000))
        try await Task.sleep(for: .milliseconds(150))
        precondition(decisions.count == 2 && approve.isEnabled && cancel.isEnabled)
        cancel.performClick(nil)
        cancel.performClick(nil)
        precondition(decisions.count == 3 && !review.needsDesktopCover)
        let explicit = try JSONSerialization.jsonObject(with: JSONEncoder().encode(decisions[2])) as? [String: String]
        precondition(explicit == ["action": reportsExplicitCancelOrigin ? "cancel_control" : "cancel", "revision": "current"])
        let expired = try JSONSerialization.jsonObject(with: JSONEncoder().encode(decisions[1])) as? [String: String]
        precondition(expired == ["action": "cancel", "revision": "waiting"])

        review.render(.init(state: .pending, message: "Expiring", revision: "expiring", reviewTimeoutMilliseconds: 50))
        precondition(review.needsDesktopCover)
        review.render(update(.manual, "manual"))
        precondition(!review.needsDesktopCover)
        review.render(.init(state: .pending, message: "Fresh", revision: "fresh", reviewTimeoutMilliseconds: 50))
        precondition(review.needsDesktopCover)
        review.render(update(.terminal, "finished"))
        try await Task.sleep(for: .milliseconds(150))
        precondition(closed == 1 && decisions.count == 3 && !review.needsDesktopCover)

        let closing = ActionReviewWindow(
            requiresOperatorAuthentication: true,
            reportsExplicitCancelOrigin: reportsExplicitCancelOrigin,
            onDecision: { decisions.append($0) },
            onClose: { closed += 1 }
        )
        closing.render(.init(state: .pending, message: "Window closed", revision: "closing", reviewTimeoutMilliseconds: 30_000))
        _ = closing.windowShouldClose(closing.window)
        precondition(closed == 2 && decisions.count == 4 && !closing.needsDesktopCover)
        precondition(decisions.last == .init(action: .cancel, revision: "closing"))
    }

    private static func checkAuthenticatedActionReviewLock() throws {
        typealias Lock = AuthenticatedActionReviewLock
        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: directory) }

        precondition(!Lock.reviewPending(in: directory))
        var firstCapture = Lock.acquireCapture(in: directory)
        var secondCapture = Lock.acquireCapture(in: directory)
        var review = Lock.acquire(in: directory)
        withExtendedLifetime((firstCapture, secondCapture, review)) {
            precondition(firstCapture != nil && secondCapture != nil && review != nil)
            precondition(Lock.reviewPending(in: directory))
            precondition(Lock.acquire(in: directory) == nil)
            precondition(Lock.acquireCapture(in: directory) == nil)
            precondition(Lock.awaitCaptureQuiescence(in: directory, timeout: .zero) == nil)
        }

        firstCapture = nil
        withExtendedLifetime(secondCapture) {
            precondition(Lock.awaitCaptureQuiescence(in: directory, timeout: .zero) == nil)
        }
        secondCapture = nil
        var barrier = Lock.awaitCaptureQuiescence(in: directory, timeout: .zero)
        withExtendedLifetime((review, barrier)) {
            precondition(barrier != nil)
            precondition(Lock.acquireCapture(in: directory) == nil)
        }
        review = nil
        withExtendedLifetime(barrier) {
            precondition(!Lock.reviewPending(in: directory))
            precondition(Lock.acquireCapture(in: directory) == nil)
        }
        barrier = nil
        precondition(Lock.acquireCapture(in: directory) != nil)
        precondition(Lock.acquire(in: directory) != nil)

        let lock = directory.appendingPathComponent(Lock.filename)
        let target = directory.appendingPathComponent("other-file")
        try Data().write(to: target)
        try files.removeItem(at: lock)
        try files.createSymbolicLink(at: lock, withDestinationURL: target)
        precondition(Lock.acquire(in: directory) == nil)
        precondition(Lock.reviewPending(in: directory))
        precondition(Lock.acquireCapture(in: directory) == nil)
        try files.removeItem(at: lock)

        let captureLock = directory.appendingPathComponent(Lock.captureFilename)
        try files.removeItem(at: captureLock)
        try files.createSymbolicLink(at: captureLock, withDestinationURL: target)
        precondition(Lock.acquireCapture(in: directory) == nil)
        precondition(Lock.awaitCaptureQuiescence(in: directory, timeout: .zero) == nil)
    }

    private static func update(_ state: ActionReviewUpdate.State, _ revision: String) -> ActionReviewUpdate {
        ActionReviewUpdate(state: state, message: "Review update", revision: revision)
    }

    private static func control(_ action: String, in review: ActionReviewWindow) -> NSButton {
        func find(_ root: NSView) -> NSButton? {
            if let button = root as? NSButton, button.accessibilityIdentifier() == "action-review.\(action)" {
                return button
            }
            return root.subviews.lazy.compactMap(find).first
        }
        guard let content = review.window.contentView, let button = find(content) else {
            preconditionFailure("Missing action review control \(action)")
        }
        return button
    }
}
