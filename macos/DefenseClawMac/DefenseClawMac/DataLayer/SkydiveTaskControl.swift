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
import ApplicationServices
import Security

enum SkydiveTaskControl {
    enum Status: Equatable, Sendable {
        case skydiveClosed, permissionRequired, stopDisabled, stopAvailable, unavailable
    }

    enum StopResult: Equatable, Sendable {
        case requested, noStopAvailable, unavailable
    }

    struct ProcessIdentity: Hashable, Sendable {
        fileprivate let pid: pid_t
        fileprivate let launchedAt: Date

        init?(_ application: NSRunningApplication) {
            guard !application.isTerminated, let launchDate = application.launchDate else { return nil }
            pid = application.processIdentifier
            launchedAt = launchDate
        }

        func hasVendorSignature() -> Bool {
            SkydiveTaskControl.verifySignature(pid: pid)
        }
    }

    enum StopPreparation: Sendable {
        case ready(ProcessIdentity), noStopAvailable, unavailable
    }

    static let bundleIdentifier = "com.openai.sky.dive"
    private static let teamID = "2DC432GLL2"
    private static let stopLabel = "Stop Skydive"

    nonisolated static func status() -> Status {
        inspect().status
    }

    nonisolated static func prepareStop(for expected: ProcessIdentity) -> StopPreparation {
        let observation = inspect(expected: expected)
        if let stop = observation.stop { return .ready(stop.process) }
        return observation.status == .stopDisabled || observation.status == .skydiveClosed ? .noStopAvailable : .unavailable
    }

    nonisolated static func requestAccessibility() {
        let prompt = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        _ = AXIsProcessTrustedWithOptions([prompt: true] as CFDictionary)
    }

    /// Requests the vendor's available Stop action. AX acceptance confirms only the request.
    nonisolated static func requestStop(for expected: ProcessIdentity? = nil) -> StopResult {
        let observation = inspect(expected: expected)
        guard let stop = observation.stop else {
            return observation.status == .stopDisabled || observation.status == .skydiveClosed ? .noStopAvailable : .unavailable
        }
        do {
            guard try stop.access.enabled(stop.menuItem) else { return .noStopAvailable }
            guard try stop.access.enabled(stop.button) else { return .noStopAvailable }
            let current = runningApplications()
            guard current.count == 1, ProcessIdentity(current[0]) == stop.process, stop.process.hasVendorSignature(),
                  !current[0].isTerminated else { return .unavailable }
            try stop.access.prepare(stop.button)
            guard !Task.isCancelled else { return .unavailable }
            return AXUIElementPerformAction(stop.button, kAXPressAction as CFString) == .success ? .requested : .unavailable
        } catch {
            return .unavailable
        }
    }

    private struct NativeStop {
        let process: ProcessIdentity
        let access: AXRead
        let menuItem: AXUIElement
        let button: AXUIElement
    }

    private static func inspect(expected: ProcessIdentity? = nil) -> (status: Status, stop: NativeStop?) {
        let applications = runningApplications()
        guard !applications.isEmpty else { return (.skydiveClosed, nil) }
        guard applications.count == 1, let process = ProcessIdentity(applications[0]) else { return (.unavailable, nil) }
        let pid = applications[0].processIdentifier
        guard expected == nil || expected == process, process.hasVendorSignature() else { return (.unavailable, nil) }
        guard AXIsProcessTrusted() else { return (.permissionRequired, nil) }

        let access = AXRead()
        let application = AXUIElementCreateApplication(pid)
        do {
            guard let menu: AXUIElement = try access.attribute(kAXMenuBarAttribute, on: application),
                  let menuItem = try access.stopControl(in: [menu], role: kAXMenuItemRole),
                  belongsToApplication(menuItem, pid: pid) else {
                return (.unavailable, nil)
            }
            // Both native controls can be enabled for an unsent draft.
            // Their state only establishes whether Stop can be requested.
            guard try access.enabled(menuItem) else { return (.stopDisabled, nil) }
            guard let windows: [AXUIElement] = try access.attribute(kAXWindowsAttribute, on: application),
                  let button = try access.stopControl(in: windows, role: kAXButtonRole),
                  belongsToApplication(button, pid: pid) else { return (.unavailable, nil) }
            guard try access.enabled(button), try access.canPress(button) else { return (.stopDisabled, nil) }
            return (.stopAvailable, NativeStop(process: process, access: access, menuItem: menuItem, button: button))
        } catch {
            return (.unavailable, nil)
        }
    }

    static func runningApplications() -> [NSRunningApplication] {
        NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier).filter { !$0.isTerminated }
    }

    private static func belongsToApplication(_ element: AXUIElement, pid: pid_t) -> Bool {
        var elementPID: pid_t = 0
        return AXUIElementGetPid(element, &elementPID) == .success && elementPID == pid
    }

    private static func verifySignature(pid: pid_t) -> Bool {
        let signingRequirement = #"anchor apple generic and identifier "\#(bundleIdentifier)" and certificate leaf[subject.OU] = "\#(teamID)""#
        var requirement: SecRequirement?
        var code: SecCode?
        let attributes = [kSecGuestAttributePid as String: pid] as CFDictionary
        guard pid > 0, SecRequirementCreateWithString(signingRequirement as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    private struct AXRead {
        private struct Unavailable: Error {}
        private let deadline = DispatchTime.now().uptimeNanoseconds + 1_500_000_000

        func prepare(_ element: AXUIElement) throws {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw Unavailable() }
            let timeout = min(Float(deadline - now) / 1_000_000_000, 0.2)
            guard AXUIElementSetMessagingTimeout(element, timeout) == .success else { throw Unavailable() }
        }

        func attribute<T>(_ attribute: String, on element: AXUIElement) throws -> T? {
            try prepare(element)
            var value: CFTypeRef?
            switch AXUIElementCopyAttributeValue(element, attribute as CFString, &value) {
            case .success:
                guard let typed = value as? T else { throw Unavailable() }
                return typed
            case .attributeUnsupported, .noValue:
                return nil
            default:
                throw Unavailable()
            }
        }

        func enabled(_ element: AXUIElement) throws -> Bool {
            guard let enabled: Bool = try attribute(kAXEnabledAttribute, on: element) else { throw Unavailable() }
            return enabled
        }

        func canPress(_ element: AXUIElement) throws -> Bool {
            try prepare(element)
            var actions: CFArray?
            guard AXUIElementCopyActionNames(element, &actions) == .success else { throw Unavailable() }
            return (actions as? [String])?.contains(kAXPressAction) == true
        }

        func stopControl(in roots: [AXUIElement], role: String) throws -> AXUIElement? {
            var remaining = roots
            var match: AXUIElement?
            var visited = 0
            while let element = remaining.popLast() {
                visited += 1
                guard visited + remaining.count <= 320 else { throw Unavailable() }
                let elementRole: String? = try attribute(kAXRoleAttribute, on: element)
                if elementRole == role {
                    let title: String? = try attribute(kAXTitleAttribute, on: element)
                    let description: String? = role == kAXButtonRole && title != stopLabel
                        ? try attribute(kAXDescriptionAttribute, on: element) : nil
                    if title == stopLabel || description == stopLabel {
                        guard match == nil else { throw Unavailable() }
                        match = element
                    }
                }
                let children: [AXUIElement]? = try attribute(kAXChildrenAttribute, on: element)
                remaining.append(contentsOf: children ?? [])
            }
            return match
        }
    }
}
