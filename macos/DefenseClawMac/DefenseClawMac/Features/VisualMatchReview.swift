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
    enum Decision { case resume, stop, endSkydive, unavailable }

    private enum SkydiveEnd { case idle, unavailable, unconfirmed }

    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 615, height: 350),
                                  styleMask: [.titled], backing: .buffered, defer: false)
    private let status = NSTextField(wrappingLabelWithString: "Authenticate with macOS to continue.")
    private let resumeButton = NSButton()
    private let stopButton = NSButton()
    private let endSkydiveButton = NSButton()
    private let onDecision: (Decision) -> Void
    private lazy var cover = DesktopReviewCover(keepsFocus: true) { [weak self] in self?.onDecision(.unavailable) }
    private var authentication: (id: UUID, context: LAContext)?
    private var endTask: Task<Void, Never>?

    init(conditions: [String], showSkydiveStop: Bool, onDecision: @escaping (Decision) -> Void) {
        self.onDecision = onDecision
        super.init()
        window.title = "DefenseClaw Desktop Hold"
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()

        let heading = NSTextField(labelWithString: "Foreground input held")
        heading.font = .systemFont(ofSize: 23, weight: .semibold)
        let rule = NSTextField(wrappingLabelWithString: conditions.joined(separator: "\n"))
        rule.maximumNumberOfLines = 4
        let scope = NSTextField(wrappingLabelWithString:
            "Jev found a match. Capture and uploads are paused. The review takes focus and covers clicks. Direct Accessibility actions and background automation can continue.")
        scope.textColor = .secondaryLabelColor
        status.textColor = .secondaryLabelColor

        resumeButton.title = "Resume desktop clicks"
        resumeButton.setAccessibilityIdentifier("visual-match-review.resume")
        resumeButton.setAccessibilityLabel("Authenticate to resume desktop clicks")
        resumeButton.action = #selector(requestResume)
        stopButton.title = "Stop monitoring"
        stopButton.setAccessibilityIdentifier("visual-match-review.stop")
        stopButton.setAccessibilityLabel("Authenticate to stop monitoring")
        stopButton.action = #selector(requestStop)
        endSkydiveButton.title = "End Skydive task"
        endSkydiveButton.setAccessibilityIdentifier("visual-match-review.end-skydive")
        endSkydiveButton.toolTip = "End the current Skydive task and stop this monitoring session."
        endSkydiveButton.action = #selector(requestEndSkydive)
        for button in [endSkydiveButton, stopButton, resumeButton] {
            button.target = self
            button.bezelStyle = .rounded
        }
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let actions = NSStackView(views: showSkydiveStop
            ? [spacer, endSkydiveButton, stopButton, resumeButton] : [spacer, stopButton, resumeButton])
        actions.alignment = .centerY
        actions.spacing = 10
        let stack = NSStackView(views: [heading, rule, scope, status, actions])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        if let content = window.contentView {
            stack.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
                stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
                stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
                stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -24),
            ] + [rule, scope, status, actions].map { $0.widthAnchor.constraint(equalTo: stack.widthAnchor) })
        }
    }

    func show() -> Bool {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return false }
        focus()
        guard cover.show(under: window) else {
            dismiss()
            return false
        }
        return true
    }

    func focus() {
        guard authentication == nil else { return }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func dismiss() {
        authentication?.context.invalidate()
        authentication = nil
        endTask?.cancel()
        endTask = nil
        cover.dismiss()
        window.orderOut(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { false }

    @objc private func requestResume() { authenticate(.resume) }
    @objc private func requestStop() { authenticate(.stop) }
    @objc private func requestEndSkydive() { authenticate(.endSkydive) }

    private func authenticate(_ decision: Decision) {
        guard authentication == nil, endTask == nil, window.isVisible else { return }
        let reason: String
        switch decision {
        case .resume: reason = "resume desktop clicks"
        case .stop: reason = "stop monitoring and resume desktop clicks"
        case .endSkydive: reason = "end the current Skydive task and stop monitoring"
        case .unavailable: return
        }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            status.stringValue = "macOS authentication is unavailable. Foreground input remains held."
            return
        }
        let attempt = UUID()
        authentication = (attempt, context)
        setActionsEnabled(false)
        cover.setAuthenticating(true)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] approved, _ in
            DispatchQueue.main.async {
                guard let self, self.authentication?.id == attempt else { return }
                self.authentication = nil
                if !approved {
                    self.cover.setAuthenticating(false)
                    self.status.stringValue = "Authentication did not complete. Foreground input remains held."
                    self.setActionsEnabled(true)
                    self.focus()
                } else if decision == .endSkydive {
                    self.requestSkydiveStop()
                } else {
                    self.onDecision(decision)
                }
            }
        }
    }

    private func setActionsEnabled(_ enabled: Bool) {
        for button in [endSkydiveButton, stopButton, resumeButton] { button.isEnabled = enabled }
    }

    private func requestSkydiveStop() {
        cover.setAuthenticating(false)
        status.stringValue = "Requesting Stop in Skydive…"
        focus()
        let worker = Task.detached { await Self.endCurrentSkydiveTask() }
        endTask = Task { [weak self] in
            let result = await withTaskCancellationHandler {
                await worker.value
            } onCancel: {
                worker.cancel()
            }
            guard let self, !Task.isCancelled else { return }
            self.endTask = nil
            switch result {
            case .idle:
                self.onDecision(.endSkydive)
            case .unavailable:
                self.status.stringValue = "Could not request Stop in Skydive. Foreground input remains held."
                self.setActionsEnabled(true)
            case .unconfirmed:
                self.status.stringValue = "Stop requested. Could not confirm Skydive is idle. Foreground input remains held."
                self.setActionsEnabled(true)
            }
        }
    }

    private nonisolated static func endCurrentSkydiveTask() async -> SkydiveEnd {
        guard !Task.isCancelled else { return .unconfirmed }
        switch SkydiveTaskControl.requestStop() {
        case .noActiveTask: return .idle
        case .unavailable: return .unavailable
        case .requested: break
        }
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(2)
        repeat {
            let current = SkydiveTaskControl.status()
            if current == .idle || current == .skydiveClosed { return .idle }
            do { try await clock.sleep(for: .milliseconds(200)) } catch { return .unconfirmed }
        } while clock.now < deadline
        return .unconfirmed
    }
}
