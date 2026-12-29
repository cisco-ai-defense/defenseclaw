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
import Darwin
import Foundation
import LocalAuthentication

struct ActionReviewUpdate: Decodable, Sendable {
    enum State: String, Decodable, Sendable {
        case preparing, pending, manual, stale, terminal
    }

    let state: State
    let message: String
    let revision: String
    var foregroundProcessID: Int32?
    var allowsTakeControl: Bool?
    var reviewTimeoutMilliseconds: UInt32?
}

struct ActionReviewDecision: Encodable, Equatable, Sendable {
    enum Action: String, CaseIterable, Encodable, Sendable {
        case approve, cancel, takeControl = "take_control", returnControl = "return_control"

        var title: String {
            switch self {
            case .approve: "Approve action"
            case .cancel: "Cancel action"
            case .takeControl: "Take control"
            case .returnControl: "Return control"
            }
        }
    }

    let action: Action
    let revision: String
    var fromCancelControl = false

    private enum CodingKeys: String, CodingKey { case action, revision }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(action == .cancel && fromCancelControl ? "cancel_control" : action.rawValue, forKey: .action)
        try fields.encode(revision, forKey: .revision)
    }
}

@MainActor
final class DesktopReviewCover: NSObject {
    private let keepsFocus: Bool
    private let onFailure: () -> Void
    private weak var reviewWindow: NSWindow?
    private var originalLevel: NSWindow.Level?
    private var originalCollectionBehavior: NSWindow.CollectionBehavior?
    private var covers: [ActionReviewDesktopCover] = []
    private var authenticating = false

    // Bring system authentication above both app-owned layers.
    private var coverLevel: NSWindow.Level {
        authenticating ? NSWindow.Level(rawValue: NSWindow.Level.normal.rawValue + 1) : .modalPanel
    }

    init(keepsFocus: Bool = false, onFailure: @escaping () -> Void = {}) {
        self.keepsFocus = keepsFocus
        self.onFailure = onFailure
    }

    func show(under window: NSWindow) -> Bool {
        let screens = NSScreen.screens
        guard window.isVisible, !screens.isEmpty else {
            dismiss()
            return false
        }
        if reviewWindow !== window {
            dismiss()
            reviewWindow = window
            originalLevel = window.level
            originalCollectionBehavior = window.collectionBehavior
            window.collectionBehavior = window.collectionBehavior
                .subtracting([.moveToActiveSpace, .fullScreenPrimary, .fullScreenNone])
                .union([.canJoinAllSpaces, .fullScreenAuxiliary])
            updateLevels()
            NotificationCenter.default.addObserver(self, selector: #selector(screenParametersChanged(_:)),
                                                   name: NSApplication.didChangeScreenParametersNotification, object: nil)
            NotificationCenter.default.addObserver(self, selector: #selector(reviewAppBecameActive(_:)),
                                                   name: NSApplication.didBecomeActiveNotification, object: NSApp)
            NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(screenParametersChanged(_:)),
                                                              name: NSWorkspace.activeSpaceDidChangeNotification, object: nil)
            if keepsFocus {
                NotificationCenter.default.addObserver(self, selector: #selector(reviewAppBecameActive(_:)),
                                                       name: NSWindow.didResignKeyNotification, object: window)
                NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(reviewAppBecameActive(_:)),
                                                                  name: NSWorkspace.didActivateApplicationNotification, object: nil)
            }
        }
        let frames = screens.map(\.frame)
        if frames == covers.map(\.frame), covers.allSatisfy(\.isVisible) { return true }
        if !screens.contains(where: { $0.visibleFrame.intersects(window.frame) }) { window.center() }
        let next = frames.map(ActionReviewDesktopCover.init(frame:))
        for cover in next {
            cover.level = coverLevel
            cover.orderFrontRegardless()
        }
        for cover in covers { cover.orderOut(nil) }
        covers = next
        if covers.allSatisfy(\.isVisible), frames == covers.map(\.frame) { return true }
        dismiss()
        return false
    }

    func dismiss() {
        NotificationCenter.default.removeObserver(self, name: NSApplication.didChangeScreenParametersNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSApplication.didBecomeActiveNotification, object: NSApp)
        NSWorkspace.shared.notificationCenter.removeObserver(self, name: NSWorkspace.activeSpaceDidChangeNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSWindow.didResignKeyNotification, object: nil)
        NSWorkspace.shared.notificationCenter.removeObserver(self, name: NSWorkspace.didActivateApplicationNotification, object: nil)
        for cover in covers { cover.orderOut(nil) }
        covers.removeAll()
        if let originalLevel { reviewWindow?.level = originalLevel }
        if let originalCollectionBehavior { reviewWindow?.collectionBehavior = originalCollectionBehavior }
        reviewWindow = nil
        originalLevel = nil
        originalCollectionBehavior = nil
        authenticating = false
    }

    func setAuthenticating(_ active: Bool) {
        guard authenticating != active else { return }
        authenticating = active
        updateLevels()
    }

    private func updateLevels() {
        for cover in covers { cover.level = coverLevel }
        reviewWindow?.level = NSWindow.Level(rawValue: coverLevel.rawValue + 1)
    }

    @objc private nonisolated func screenParametersChanged(_ notification: Notification) {
        Task { @MainActor [weak self] in self?.refreshAfterScreenChange() }
    }

    @objc private nonisolated func reviewAppBecameActive(_ notification: Notification) {
        Task { @MainActor [weak self] in self?.restoreReviewKeyWindow() }
    }

    private func restoreReviewKeyWindow() {
        guard !authenticating, let reviewWindow, reviewWindow.isVisible else { return }
        if !NSApp.isActive {
            guard keepsFocus, NSWorkspace.shared.frontmostApplication?.activationPolicy == .regular,
                  let session = CGSessionCopyCurrentDictionary() as? [String: Any],
                  session[kCGSessionOnConsoleKey as String] as? Bool == true,
                  session[kCGSessionLoginDoneKey as String] as? Bool == true else { return }
            NSApp.activate(ignoringOtherApps: true)
        }
        if !reviewWindow.isKeyWindow { reviewWindow.makeKey() }
    }

    private func refreshAfterScreenChange() {
        guard let reviewWindow else {
            dismiss()
            return
        }
        if show(under: reviewWindow) {
            for cover in covers { cover.orderFrontRegardless() }
            reviewWindow.orderFrontRegardless()
            restoreReviewKeyWindow()
        } else {
            onFailure()
        }
    }
}

@MainActor
final class ActionReviewDesktopCover: NSWindow {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }

    init(frame: NSRect) {
        super.init(contentRect: frame, styleMask: .borderless, backing: .buffered, defer: false)
        setFrame(frame, display: false)
        backgroundColor = .black
        isOpaque = true
        alphaValue = 0.78
        level = .modalPanel
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        hasShadow = false
        isReleasedWhenClosed = false
        hidesOnDeactivate = false
        ignoresMouseEvents = false
        contentView = PointerSink()
    }

    override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect {
        frameRect
    }

    private final class PointerSink: NSView {
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
        override func mouseDown(with event: NSEvent) {}
        override func rightMouseDown(with event: NSEvent) {}
        override func otherMouseDown(with event: NSEvent) {}
        override func scrollWheel(with event: NSEvent) {}
    }
}

@MainActor
final class ActionReviewWindow: NSObject, NSWindowDelegate, NSApplicationDelegate {
    let window: NSWindow

    private let requiresOperatorAuthentication: Bool
    private let reportsExplicitCancelOrigin: Bool
    private let onDecision: (ActionReviewDecision) -> Void
    private let onClose: () -> Void
    private let heading = NSTextField(labelWithString: "")
    private let message = NSTextField(wrappingLabelWithString: "")
    private let approvalHint = NSTextField(wrappingLabelWithString:
        "Authenticate with macOS to approve only this action. The cover intercepts ordinary clicks. Other automation can continue.")
    private let actionRow = NSStackView()
    private var buttons: [ActionReviewDecision.Action: NSButton] = [:]
    private var update = ActionReviewUpdate(state: .preparing, message: "Waiting for an action to review.", revision: "")
    private var decidedRevisions = Set<String>()
    private var operatorDeadline: ContinuousClock.Instant?
    private var operatorTimeout: Task<Void, Never>?
    private var operatorAuthentication: (id: UUID, context: LAContext)?
    private lazy var desktopCover = requiresOperatorAuthentication
        ? DesktopReviewCover(onFailure: { [weak self] in self?.respond(.cancel) })
        : nil
    private var takingControl = false
    private var finished = false

    init(requiresOperatorAuthentication: Bool = false, reportsExplicitCancelOrigin: Bool = false,
         onDecision: @escaping (ActionReviewDecision) -> Void, onClose: @escaping () -> Void) {
        self.requiresOperatorAuthentication = requiresOperatorAuthentication
        self.reportsExplicitCancelOrigin = requiresOperatorAuthentication && reportsExplicitCancelOrigin
        self.onDecision = onDecision
        self.onClose = onClose
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 480, height: requiresOperatorAuthentication ? 296 : 245),
            styleMask: [.titled, .closable], backing: .buffered, defer: false
        )
        super.init()
        window.title = "DefenseClaw Action Review"
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        configureContent()
        render(update)
    }

    func present() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        refreshDesktopCovers()
    }

    func render(_ next: ActionReviewUpdate) {
        guard !finished else { return }
        let newPending = next.state == .pending && (update.state != .pending || update.revision != next.revision)
        if requiresOperatorAuthentication {
            // A revision identifies immutable review content and cannot renew its own deadline.
            if next.state == .pending, !newPending { return }
            clearOperatorReview()
            desktopCover?.setAuthenticating(false)
        }
        let handoff = takingControl && update.state == .pending && next.state == .manual
        if update.revision != next.revision { takingControl = false }
        update = next
        switch next.state {
        case .preparing: heading.stringValue = "Preparing action review"
        case .pending: heading.stringValue = "Review the proposed action"
        case .manual: heading.stringValue = "You’re in control"
        case .stale: heading.stringValue = "This review is out of date"
        case .terminal:
            finish()
            return
        }
        message.stringValue = next.message
        approvalHint.isHidden = next.state != .pending

        let available = actions(for: next)
        let canRespond = !next.revision.isEmpty && !decidedRevisions.contains(next.revision)
        for (action, button) in buttons {
            button.isHidden = !available.contains(action)
            button.isEnabled = canRespond && available.contains(action)
        }
        if requiresOperatorAuthentication, newPending, canRespond { startOperatorReview(next) }
        if newPending, window.isVisible {
            present()
        } else {
            refreshDesktopCovers()
        }
        if handoff, let pid = next.foregroundProcessID, pid > 0,
           let target = NSRunningApplication(processIdentifier: pid), target != .current {
            NSApp.yieldActivation(to: target)
            target.activate(from: .current, options: [])
        }
    }

    func endOfInput() {
        finish()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        requestClose()
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        requestClose()
        return .terminateNow
    }

    var needsDesktopCover: Bool {
        requiresOperatorAuthentication && !finished && update.state == .pending && operatorDeadline != nil
    }

    private func refreshDesktopCovers() {
        guard let desktopCover else { return }
        guard needsDesktopCover, window.isVisible else {
            desktopCover.dismiss()
            return
        }
        if !desktopCover.show(under: window) { respond(.cancel) }
    }

    private func configureContent() {
        guard let content = window.contentView else { return }
        heading.font = .systemFont(ofSize: 23, weight: .semibold)
        heading.lineBreakMode = .byTruncatingTail
        message.font = .systemFont(ofSize: 15)
        message.textColor = .secondaryLabelColor
        message.isSelectable = true
        message.maximumNumberOfLines = 5
        message.lineBreakMode = .byWordWrapping

        let detail: NSView
        if requiresOperatorAuthentication {
            approvalHint.font = .systemFont(ofSize: 13)
            approvalHint.textColor = .secondaryLabelColor
            let stack = NSStackView(views: [message, approvalHint])
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 12
            message.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
            detail = stack
        } else {
            detail = message
        }

        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: 23, weight: .semibold)
        icon.imageScaling = .scaleProportionallyDown
        icon.contentTintColor = .controlAccentColor
        let header = NSStackView(views: [icon, heading])
        header.alignment = .centerY
        header.spacing = 10

        for action in ActionReviewDecision.Action.allCases {
            let button = NSButton(title: action.title, target: self, action: #selector(buttonPressed(_:)))
            button.bezelStyle = .rounded
            button.identifier = .init(action.rawValue)
            button.setAccessibilityIdentifier("action-review.\(action.rawValue)")
            if action == .approve, requiresOperatorAuthentication {
                button.title = "Authenticate to approve"
                button.setAccessibilityLabel("Authenticate to approve action")
            }
            if action == .cancel {
                if reportsExplicitCancelOrigin {
                    button.title = "Stop computer use"
                    button.setAccessibilityLabel("Stop computer use")
                } else {
                    button.keyEquivalent = "\u{1b}"
                }
            }
            buttons[action] = button
        }
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        actionRow.alignment = .centerY
        actionRow.spacing = 10
        actionRow.addArrangedSubview(spacer)
        for action in [ActionReviewDecision.Action.cancel, .takeControl, .returnControl, .approve] {
            if let button = buttons[action] { actionRow.addArrangedSubview(button) }
        }

        for view in [header, detail, actionRow] {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(equalToConstant: 27),
            icon.heightAnchor.constraint(equalToConstant: 27),
            header.topAnchor.constraint(equalTo: content.topAnchor, constant: 28),
            header.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 28),
            header.trailingAnchor.constraint(lessThanOrEqualTo: content.trailingAnchor, constant: -28),
            detail.leadingAnchor.constraint(equalTo: header.leadingAnchor),
            detail.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -28),
            detail.topAnchor.constraint(equalTo: header.bottomAnchor, constant: 16),
            detail.bottomAnchor.constraint(lessThanOrEqualTo: actionRow.topAnchor, constant: -18),
            actionRow.leadingAnchor.constraint(equalTo: header.leadingAnchor),
            actionRow.trailingAnchor.constraint(equalTo: detail.trailingAnchor),
            actionRow.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -24)
        ])
    }

    private func actions(for update: ActionReviewUpdate) -> [ActionReviewDecision.Action] {
        let allowsTakeControl = !requiresOperatorAuthentication && update.allowsTakeControl != false
        return switch update.state {
        case .pending: allowsTakeControl ? [.approve, .cancel, .takeControl] : [.approve, .cancel]
        case .manual: allowsTakeControl ? [.cancel, .returnControl] : [.cancel]
        case .stale: [.cancel]
        case .preparing, .terminal: []
        }
    }

    @objc private func buttonPressed(_ sender: NSButton) {
        guard let identifier = sender.identifier,
              let action = ActionReviewDecision.Action(rawValue: identifier.rawValue) else { return }
        if action == .approve, requiresOperatorAuthentication {
            authenticateOperator()
        } else {
            let fromCancelControl = reportsExplicitCancelOrigin && action == .cancel && sender === buttons[.cancel]
                && sender.isEnabled && !sender.isHidden && update.state == .pending
                && operatorDeadline.map { ContinuousClock.now < $0 } == true
            respond(action, fromCancelControl: fromCancelControl)
        }
    }

    private func startOperatorReview(_ request: ActionReviewUpdate) {
        guard let timeout = request.reviewTimeoutMilliseconds, timeout > 0 else {
            respond(.cancel)
            return
        }
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(timeout))
        operatorDeadline = deadline
        operatorTimeout = Task { [weak self] in
            do { try await ContinuousClock().sleep(until: deadline) } catch { return }
            guard let self, self.update.revision == request.revision, self.operatorDeadline == deadline else { return }
            self.respond(.cancel)
        }
    }

    private func authenticateOperator() {
        guard let deadline = operatorDeadline, operatorAuthentication == nil else { return }
        guard ContinuousClock.now < deadline else {
            respond(.cancel)
            return
        }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            respond(.cancel)
            return
        }
        let attemptID = UUID()
        operatorAuthentication = (attemptID, context)
        buttons[.approve]?.isEnabled = false
        let revision = update.revision
        desktopCover?.setAuthenticating(true)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "approve the action you reviewed") {
            [weak self] authenticated, _ in
            DispatchQueue.main.async {
                guard let self, self.operatorAuthentication?.id == attemptID,
                      self.update.revision == revision, self.operatorDeadline == deadline else { return }
                self.respond(authenticated && ContinuousClock.now < deadline ? .approve : .cancel)
            }
        }
    }

    private func clearOperatorReview() {
        operatorDeadline = nil
        operatorTimeout?.cancel()
        operatorTimeout = nil
        operatorAuthentication?.context.invalidate()
        operatorAuthentication = nil
    }

    private func respond(_ action: ActionReviewDecision.Action, fromCancelControl: Bool = false) {
        guard !finished, actions(for: update).contains(action), !update.revision.isEmpty,
              decidedRevisions.insert(update.revision).inserted else { return }
        clearOperatorReview()
        desktopCover?.dismiss()
        takingControl = action == .takeControl
        for button in buttons.values { button.isEnabled = false }
        onDecision(ActionReviewDecision(action: action, revision: update.revision, fromCancelControl: fromCancelControl))
    }

    private func requestClose() {
        respond(.cancel)
        finish()
    }

    private func finish() {
        guard !finished else { return }
        finished = true
        clearOperatorReview()
        desktopCover?.dismiss()
        window.orderOut(nil)
        onClose()
    }

    static func runIfRequested() {
        let arguments = CommandLine.arguments.dropFirst()
        guard arguments.contains("--action-review-stdio") else { return }
        let requiresOperatorAuthentication = arguments.contains("--require-operator-authentication")
        let requiresExclusiveReview = arguments.contains("--require-exclusive-operator-review")
        let reportsExplicitCancelOrigin = arguments.contains("--require-explicit-cancel-origin")
        if requiresExclusiveReview && !requiresOperatorAuthentication { exit(EXIT_FAILURE) }
        if reportsExplicitCancelOrigin && !requiresExclusiveReview { exit(EXIT_FAILURE) }
        let reviewLock = requiresOperatorAuthentication ? AuthenticatedActionReviewLock.acquire() : nil
        if requiresOperatorAuthentication && reviewLock == nil { exit(EXIT_FAILURE) }
        let captureBarrier = requiresOperatorAuthentication ? AuthenticatedActionReviewLock.awaitCaptureQuiescence() : nil
        if requiresOperatorAuthentication && captureBarrier == nil { exit(EXIT_FAILURE) }
        let app = NSApplication.shared
        let review = ActionReviewWindow(
            requiresOperatorAuthentication: requiresOperatorAuthentication,
            reportsExplicitCancelOrigin: reportsExplicitCancelOrigin,
            onDecision: { decision in
                guard var line = try? JSONEncoder().encode(decision) else { return }
                line.append(0x0a)
                try? FileHandle.standardOutput.write(contentsOf: line)
            }, onClose: { exit(EXIT_SUCCESS) }
        )

        app.delegate = review
        app.setActivationPolicy(.regular)
        review.present()
        DispatchQueue.global(qos: .userInitiated).async {
            readUpdates { update in
                DispatchQueue.main.async {
                    if let update { review.render(update) } else { review.endOfInput() }
                }
            }
        }
        if requiresOperatorAuthentication {
            let payload: String
            if reportsExplicitCancelOrigin {
                payload = #"{"protocol":1,"operatorAuthentication":true,"exclusiveOperatorReview":true,"explicitCancelOrigin":true}"#
            } else if requiresExclusiveReview {
                payload = #"{"protocol":1,"operatorAuthentication":true,"exclusiveOperatorReview":true}"#
            } else {
                payload = #"{"protocol":1,"operatorAuthentication":true}"#
            }
            var handshake = Data(payload.utf8)
            handshake.append(0x0a)
            do { try FileHandle.standardOutput.write(contentsOf: handshake) } catch { exit(EXIT_FAILURE) }
        }
        withExtendedLifetime((reviewLock, captureBarrier)) { app.run() }
        exit(EXIT_SUCCESS)
    }

    nonisolated private static func readUpdates(_ receive: (ActionReviewUpdate?) -> Void) {
        let decoder = JSONDecoder()
        let input = FileHandle.standardInput
        var buffered = Data()
        defer { receive(nil) }

        do {
            // availableData returns after a pipe write, without waiting to fill a buffer.
            // read(upToCount:) can wait for more bytes on a pipe with a live writer.
            while case let chunk = input.availableData, !chunk.isEmpty {
                buffered.append(chunk)
                while let newline = buffered.firstIndex(of: 0x0a) {
                    let line = buffered.prefix(upTo: newline)
                    guard line.count <= 16_384 else { return }
                    let update = try decoder.decode(ActionReviewUpdate.self, from: line)
                    guard !update.revision.isEmpty, update.revision.utf8.count <= 256 else { return }
                    receive(update)
                    buffered.removeSubrange(...newline)
                }
                guard buffered.count <= 16_384 else { return }
            }
        } catch {
            // End the review on an invalid message so the parent can cancel the pending action.
        }
    }
}
