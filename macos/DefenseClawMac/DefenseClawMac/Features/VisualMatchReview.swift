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
    enum Decision { case resume, stop, unavailable }

    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 530, height: 278),
                                  styleMask: [.titled], backing: .buffered, defer: false)
    private let status = NSTextField(wrappingLabelWithString: "Authenticate with macOS to resume clicks or stop monitoring.")
    private let resumeButton = NSButton()
    private let stopButton = NSButton()
    private let onDecision: (Decision) -> Void
    private lazy var cover = DesktopReviewCover { [weak self] in self?.onDecision(.unavailable) }
    private var authentication: (id: UUID, context: LAContext)?

    init(conditions: [String], onDecision: @escaping (Decision) -> Void) {
        self.onDecision = onDecision
        super.init()
        window.title = "DefenseClaw Desktop Hold"
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()

        let heading = NSTextField(labelWithString: "Foreground clicks held")
        heading.font = .systemFont(ofSize: 23, weight: .semibold)
        let rule = NSTextField(wrappingLabelWithString: conditions.joined(separator: "\n"))
        rule.maximumNumberOfLines = 4
        let scope = NSTextField(wrappingLabelWithString:
            "Jev found a match on the monitored display. Capture and uploads are paused. Direct Accessibility actions, background automation, and actions already underway can continue.")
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
        for button in [stopButton, resumeButton] {
            button.target = self
            button.bezelStyle = .rounded
        }
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let actions = NSStackView(views: [spacer, stopButton, resumeButton])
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
        cover.dismiss()
        window.orderOut(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { false }

    @objc private func requestResume() { authenticate(.resume) }
    @objc private func requestStop() { authenticate(.stop) }

    private func authenticate(_ decision: Decision) {
        guard authentication == nil else { return }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            status.stringValue = "macOS authentication is unavailable. Foreground clicks remain held."
            return
        }
        let attempt = UUID()
        authentication = (attempt, context)
        resumeButton.isEnabled = false
        stopButton.isEnabled = false
        cover.setAuthenticating(true)
        let reason = decision == .resume ? "resume desktop clicks" : "stop monitoring and resume desktop clicks"
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] approved, _ in
            DispatchQueue.main.async {
                guard let self, self.authentication?.id == attempt else { return }
                self.authentication = nil
                if approved {
                    self.onDecision(decision)
                } else {
                    self.cover.setAuthenticating(false)
                    self.status.stringValue = "Authentication did not complete. Foreground clicks remain held."
                    self.resumeButton.isEnabled = true
                    self.stopButton.isEnabled = true
                    self.focus()
                }
            }
        }
    }
}
