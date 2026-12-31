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
import LocalAuthentication

@MainActor
final class VisualMatchReview: NSObject, NSWindowDelegate {
    enum Decision { case resume, taskCancelled, taskAlreadyIdle, stop, unavailable }

    private let window: NSWindow
    private let preferredContentSize: NSSize
    private let status = NSTextField(wrappingLabelWithString: "Your decision requires macOS authentication.")
    private let resumeButton = NSButton()
    private let stopButton = NSButton()
    private let skydiveStopButton = NSButton()
    private let actions = NSStackView()
    private let actionSpacer = NSView()
    private let skydiveProcess: SkydiveTaskControl.ProcessIdentity?
    private let onDecision: (Decision) -> Void
    private lazy var cover = DesktopReviewCover(keepsFocus: true) { [weak self] in self?.onDecision(.unavailable) }
    private weak var matchedPreview: NSImageView?
    private var authentication: (id: UUID, context: LAContext)?
    private var skydiveStopTask: Task<Void, Never>?
    private var skydiveStopNeedsRecheck = false

    init(conditions: [String], skydiveProcess: SkydiveTaskControl.ProcessIdentity?,
         matchedImage: CGImage, onDecision: @escaping (Decision) -> Void) {
        let showSkydiveStop = skydiveProcess != nil
        let size = NSSize(width: 615, height: 516)
        preferredContentSize = size
        self.skydiveProcess = skydiveProcess
        self.onDecision = onDecision
        window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                          styleMask: [.titled], backing: .buffered, defer: false)
        super.init()
        window.title = "DefenseClaw Desktop Hold"
        window.isReleasedWhenClosed = false
        window.delegate = self

        let heading = NSTextField(labelWithString: "Desktop clicks on hold")
        heading.font = .systemFont(ofSize: 23, weight: .semibold)
        let ruleHeading = NSTextField(labelWithString: conditions.count == 1 ? "Matched rule" : "Matched rules")
        let rule = NSTextField(wrappingLabelWithString: conditions.joined(separator: "\n\n"))
        rule.maximumNumberOfLines = 0
        let scope = NSTextField(wrappingLabelWithString:
            "Screen capture and uploads are paused. Direct Accessibility actions and background automation can continue.")
        scope.textColor = .secondaryLabelColor
        status.textColor = .secondaryLabelColor

        resumeButton.title = showSkydiveStop ? "Approve and continue task" : "Resume desktop clicks"
        resumeButton.setAccessibilityIdentifier("visual-match-review.resume")
        resumeButton.setAccessibilityLabel("Authenticate to \(resumeButton.title.lowercased())")
        if showSkydiveStop {
            resumeButton.toolTip = "Release the hold. A running task can continue."
        }
        resumeButton.action = #selector(requestResume)
        stopButton.title = "Stop monitoring and release"
        stopButton.setAccessibilityIdentifier("visual-match-review.stop")
        stopButton.setAccessibilityLabel("Authenticate to stop monitoring and release desktop clicks")
        stopButton.toolTip = "End this monitoring session and release desktop clicks."
        stopButton.action = #selector(requestStop)
        skydiveStopButton.title = "Cancel task"
        skydiveStopButton.setAccessibilityIdentifier("visual-match-review.end-skydive")
        skydiveStopButton.setAccessibilityLabel("Authenticate to cancel the Skydive task")
        skydiveStopButton.toolTip = "Request Skydive’s native Stop. Foreground input remains held."
        skydiveStopButton.action = #selector(requestSkydiveStop)
        for button in [skydiveStopButton, stopButton, resumeButton] {
            button.target = self
            button.bezelStyle = .rounded
        }
        stopButton.bezelStyle = .inline
        stopButton.controlSize = .small
        actionSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let buttons = showSkydiveStop
            ? [stopButton, actionSpacer, skydiveStopButton, resumeButton] : [actionSpacer, stopButton, resumeButton]
        buttons.forEach(actions.addArrangedSubview)
        actions.alignment = .centerY
        actions.spacing = 10
        let preview = NSImageView(image: NSImage(cgImage: matchedImage, size: .zero))
        preview.imageScaling = .scaleProportionallyUpOrDown
        preview.imageAlignment = .alignLeft
        preview.setAccessibilityLabel("Screen when the rule matched")
        matchedPreview = preview
        let stack = NSStackView(views: [heading, scope, ruleHeading, rule, NSTextField(labelWithString: "Matched screen"), preview])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        if let content = window.contentView {
            let footer = NSStackView(views: [status, actions])
            footer.orientation = .vertical
            footer.alignment = .leading
            footer.spacing = 12
            let scroll = NSScrollView()
            scroll.drawsBackground = false
            scroll.hasVerticalScroller = true
            scroll.autohidesScrollers = true
            scroll.scrollerStyle = .overlay
            let document = ReviewDetailsView()
            scroll.documentView = document
            let clip = scroll.contentView
            scroll.translatesAutoresizingMaskIntoConstraints = false
            document.translatesAutoresizingMaskIntoConstraints = false
            stack.translatesAutoresizingMaskIntoConstraints = false
            footer.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(scroll)
            content.addSubview(footer)
            document.addSubview(stack)
            let previewWidth = preview.widthAnchor.constraint(equalToConstant: 300)
            previewWidth.priority = .defaultHigh
            NSLayoutConstraint.activate([
                scroll.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
                scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
                scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
                scroll.bottomAnchor.constraint(equalTo: footer.topAnchor, constant: -12),
                footer.leadingAnchor.constraint(equalTo: scroll.leadingAnchor),
                footer.trailingAnchor.constraint(equalTo: scroll.trailingAnchor),
                footer.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -24),
                status.widthAnchor.constraint(equalTo: footer.widthAnchor),
                actions.widthAnchor.constraint(equalTo: footer.widthAnchor),
                document.topAnchor.constraint(equalTo: clip.topAnchor),
                document.leadingAnchor.constraint(equalTo: clip.leadingAnchor),
                document.trailingAnchor.constraint(equalTo: clip.trailingAnchor),
                stack.topAnchor.constraint(equalTo: document.topAnchor),
                stack.leadingAnchor.constraint(equalTo: document.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: document.trailingAnchor),
                stack.bottomAnchor.constraint(equalTo: document.bottomAnchor),
                rule.widthAnchor.constraint(equalTo: stack.widthAnchor),
                scope.widthAnchor.constraint(equalTo: stack.widthAnchor),
                previewWidth,
                preview.widthAnchor.constraint(lessThanOrEqualTo: stack.widthAnchor),
                preview.heightAnchor.constraint(equalToConstant: 142),
            ])
            if showSkydiveStop { window.initialFirstResponder = skydiveStopButton }
        }
    }

    private final class ReviewDetailsView: NSView {
        override var isFlipped: Bool { true }
    }

    func show() -> Bool {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return false }
        fitWindowToVisibleScreen()
        focus()
        guard cover.show(under: window) else {
            dismiss()
            return false
        }
        NotificationCenter.default.addObserver(self, selector: #selector(screenParametersChanged(_:)),
                                               name: NSApplication.didChangeScreenParametersNotification, object: nil)
        return true
    }

    @objc private nonisolated func screenParametersChanged(_ notification: Notification) {
        Task { @MainActor [weak self] in
            guard let self, window.isVisible else { return }
            fitWindowToVisibleScreen()
        }
    }

    private func fitWindowToVisibleScreen() {
        guard let screen = window.screen ?? NSScreen.main ?? NSScreen.screens.first else { return }
        let available = screen.visibleFrame.insetBy(dx: 8, dy: 8)
        guard available.width > 0, available.height > 0 else { return }
        let preferredFrame = window.frameRect(forContentRect: NSRect(origin: .zero, size: preferredContentSize))
        let width = min(preferredFrame.width, available.width)
        let height = min(preferredFrame.height, available.height)
        let compact = width < 520
        actionSpacer.isHidden = compact
        actions.orientation = compact ? .vertical : .horizontal
        actions.alignment = compact ? .trailing : .centerY
        window.setFrame(NSRect(x: available.midX - width / 2, y: available.midY - height / 2,
                               width: width, height: height), display: false)
    }

    func focus() {
        guard authentication == nil else { return }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func dismiss() {
        NotificationCenter.default.removeObserver(self, name: NSApplication.didChangeScreenParametersNotification, object: nil)
        authentication?.context.invalidate()
        authentication = nil
        skydiveStopTask?.cancel()
        skydiveStopTask = nil
        matchedPreview?.image = nil
        cover.dismiss()
        window.orderOut(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { false }

    private var canStartDecision: Bool { authentication == nil && skydiveStopTask == nil && window.isVisible }

    @objc private func requestResume() {
        authenticate(reason: resumeButton.title.lowercased()) { $0.onDecision(.resume) }
    }

    @objc private func requestStop() {
        authenticate(reason: "stop monitoring and resume desktop clicks") { $0.onDecision(.stop) }
    }

    @objc private func requestSkydiveStop() {
        guard canStartDecision else { return }
        guard let skydiveProcess, !skydiveStopButton.isHidden else { return }
        let onlyCheckingAvailability = skydiveStopNeedsRecheck
        setActionsEnabled(false)
        status.stringValue = "Checking Skydive’s Stop control…"
        let worker = Task.detached { SkydiveTaskControl.prepareStop(for: skydiveProcess) }
        skydiveStopTask = Task { [weak self] in
            let preparation = await withTaskCancellationHandler {
                await worker.value
            } onCancel: {
                worker.cancel()
            }
            guard let self, !Task.isCancelled else { return }
            self.skydiveStopTask = nil
            switch preparation {
            case .ready(let process):
                if onlyCheckingAvailability {
                    self.setSkydiveStopNeedsRecheck(false)
                    self.status.stringValue = "Skydive’s Stop control is available. Choose Cancel task to request cancellation."
                    self.setActionsEnabled(true)
                    return
                }
                self.authenticate(reason: "request cancellation in Skydive") {
                    $0.sendSkydiveStop(for: process)
                }
            case .noStopAvailable:
                self.showSkydiveStopResult(.noStopAvailable)
            case .unavailable:
                self.showSkydiveStopRetry("Could not verify Skydive’s Stop control. No cancellation request was sent.")
            }
        }
    }

    private func authenticate(reason: String, onApproval: @escaping @MainActor @Sendable (VisualMatchReview) -> Void) {
        guard canStartDecision else { return }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            status.stringValue = "macOS authentication is unavailable. Foreground input remains held."
            setActionsEnabled(true)
            return
        }
        let attempt = UUID()
        authentication = (attempt, context)
        status.stringValue = "Authenticate with macOS to continue."
        setActionsEnabled(false)
        cover.setAuthenticating(true)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] approved, _ in
            DispatchQueue.main.async { [weak self] in
                guard let self, self.authentication?.id == attempt else { return }
                self.authentication = nil
                if !approved {
                    self.cover.setAuthenticating(false)
                    self.status.stringValue = "Authentication did not complete. Foreground input remains held."
                    self.setActionsEnabled(true)
                    self.focus()
                } else {
                    onApproval(self)
                }
            }
        }
    }

    private func setActionsEnabled(_ enabled: Bool) {
        for button in [skydiveStopButton, stopButton, resumeButton] { button.isEnabled = enabled }
    }

    private func sendSkydiveStop(for process: SkydiveTaskControl.ProcessIdentity) {
        cover.setAuthenticating(false)
        status.stringValue = "Requesting cancellation in Skydive…"
        focus()
        let worker = Task.detached { await SkydiveTaskControl.requestStopAndWait(for: process) }
        skydiveStopTask = Task { [weak self] in
            let result = await withTaskCancellationHandler {
                await worker.value
            } onCancel: {
                worker.cancel()
            }
            guard let self, !Task.isCancelled else { return }
            self.skydiveStopTask = nil
            self.showSkydiveStopResult(result)
        }
    }

    private func showSkydiveStopResult(_ result: SkydiveTaskControl.StopResult) {
        switch result {
        case .stopped:
            onDecision(.taskCancelled)
            return
        case .alreadyIdle:
            onDecision(.taskAlreadyIdle)
            return
        case .requested:
            status.stringValue = "Cancellation requested in Skydive. Foreground input remains held."
            skydiveStopButton.isHidden = true
            offerReturnToDesktop()
            setActionsEnabled(true)
        case .noStopAvailable:
            showSkydiveStopRetry("Skydive’s Stop control is unavailable. No cancellation request was sent.")
        case .unavailable:
            showSkydiveStopRetry("Could not confirm cancellation in Skydive.")
        }
    }

    private func showSkydiveStopRetry(_ message: String) {
        status.stringValue = message + " Foreground input remains held."
        setSkydiveStopNeedsRecheck(true)
        offerReturnToDesktop()
        setActionsEnabled(true)
    }

    private func setSkydiveStopNeedsRecheck(_ needsRecheck: Bool) {
        skydiveStopNeedsRecheck = needsRecheck
        skydiveStopButton.title = needsRecheck ? "Check Stop availability" : "Cancel task"
        skydiveStopButton.setAccessibilityLabel(needsRecheck ? "Check Skydive Stop availability" : "Authenticate to cancel the Skydive task")
        skydiveStopButton.toolTip = needsRecheck ? "Check whether Skydive’s Stop control is available." :
            "Request Skydive’s native Stop. Foreground input remains held."
    }

    private func offerReturnToDesktop() {
        resumeButton.title = "Return to desktop"
        resumeButton.setAccessibilityLabel("Authenticate to return to desktop")
        resumeButton.toolTip = "Release the hold and return control to the desktop."
    }
}
