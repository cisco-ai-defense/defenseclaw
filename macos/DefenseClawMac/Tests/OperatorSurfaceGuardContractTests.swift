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

import Foundation

/// Source contracts for the gateway, setup and runtime-panel guards (PR 1520
/// review): the views are SwiftUI and AppState is not built standalone, so
/// these pin the guard in the code path that every entry point reaches.
@main
enum OperatorSurfaceGuardContractTests {
    static func main() throws {
        guard CommandLine.arguments.count == 2 else {
            fputs("Usage: OperatorSurfaceGuardContractTests <app-root>\n", stderr)
            exit(2)
        }
        let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let state = try source(root, "DefenseClawMac/App/AppState.swift")
        let app = try source(root, "DefenseClawMac/App/DefenseClawApp.swift")
        let mainWindow = try source(root, "DefenseClawMac/Features/MainWindow.swift")
        let overview = try source(root, "DefenseClawMac/Features/OverviewView.swift")
        let firstRun = try source(root, "DefenseClawMac/Features/FirstRunView.swift")
        let setup = try source(root, "DefenseClawMac/Features/SetupView.swift")
        let runtime = try source(root, "DefenseClawMac/Features/RuntimeFeaturesView.swift")

        // Gateway lifecycle never overlaps install.sh, which owns the gateway:
        // one admission check in runCommand, atomic with a claim the installer reads.
        let lifecycle = try body(of: "func runGatewayLifecycle(_ action: String) {", in: state)
        expect(!lifecycle.contains("installerState"),
               "the installer check belongs at command admission (runCommand), not before the Task")
        let run = try between("func runCommand(", "func configureDetectedConnector", in: state)
        let installerCheck = run.range(of: "if gatewayLifecycle, installerState.isBusy {")
        let claim = run.range(of: "if gatewayLifecycle { gatewayLifecycleCommandsInFlight += 1 }")
        let release = run.range(of: "defer { if gatewayLifecycle { gatewayLifecycleCommandsInFlight -= 1 } }")
        let dispatch = run.range(of: "await activity.run(")
        expect(installerCheck != nil && claim != nil && release != nil && dispatch != nil,
               "runCommand must check the installer, claim the lifecycle command and release the claim")
        if let installerCheck, let claim, let release, let dispatch {
            expect(installerCheck.upperBound < claim.lowerBound && claim.upperBound < release.lowerBound
                   && release.upperBound < dispatch.lowerBound,
                   "installer check, claim, release and dispatch must come in that order")
            expect(!run[installerCheck.upperBound..<claim.lowerBound].contains("await"),
                   "no suspension may separate the installer check from the lifecycle claim")
            expect(run[installerCheck.upperBound..<claim.lowerBound].contains("notify("),
                   "an installer refusal must tell the user why")
        }
        let installer = try body(of: "func runReleaseInstaller(version: String) async {", in: state)
        let claimCheck = installer.range(of: "gatewayLifecycleCommandsInFlight == 0")?.lowerBound
        let ownership = installer.range(of: "installerState = .downloading(version: version)")?.lowerBound
        expect(claimCheck != nil && ownership != nil && claimCheck! < ownership!,
               "runReleaseInstaller must refuse while a gateway lifecycle command is admitted, before taking ownership")
        if let claimCheck, let ownership {
            expect(!installer[claimCheck..<ownership].contains("await"),
                   "no suspension may separate the installer's claim check from taking ownership")
        }
        expect(state.contains("!installationMutationsAllowed || gatewayStartupInProgress || installerState.isBusy"),
               "gatewayLifecycleLocked must include the installer")
        expect(!app.contains("gatewayControlsLocked"), "the Gateway menu must use the shared lifecycle lock")
        expect(app.components(separatedBy: "appState.gatewayLifecycleLocked").count - 1 == 3,
               "Gateway menu Start, Restart and Stop must all use the shared lifecycle lock")
        expect(!overview.contains("!appState.installationMutationsAllowed || appState.gatewayStartupInProgress"),
               "Overview gateway controls must use the shared lifecycle lock")

        // A Stop confirmation applies only to the installation it was asked for.
        expect(mainWindow.contains("appState.confirmGatewayStop()"),
               "the Stop dialog must confirm through confirmGatewayStop")
        expect(!mainWindow.contains("appState.runGatewayLifecycle(\"stop\")"),
               "the Stop dialog must not stop the gateway without the installation check")
        let request = try body(of: "func requestGatewayStop() {", in: state)
        expect(request.contains("gatewayStopRequestGeneration = installationGeneration"),
               "requestGatewayStop must record the installation it was asked for")
        let confirm = try body(of: "func confirmGatewayStop() {", in: state)
        let staleGuard = confirm.range(of: "guard requested == installationGeneration, !installationBindInProgress else {")?.lowerBound
        let stop = confirm.range(of: "runGatewayLifecycle(\"stop\")")?.lowerBound
        expect(staleGuard != nil && stop != nil && staleGuard! < stop!,
               "confirmGatewayStop must refuse a confirmation from another installation")
        let bind = try body(of: "private func performInstallationBind(to resolved: InstallationContext) async -> Bool {", in: state)
        expect(bind.contains("gatewayStopConfirmationPresented = false"),
               "an installation switch must close a pending Stop confirmation")

        // Read-only gateway diagnostics do not depend on reachability.
        let control = try body(of: "private var gatewayControl: some View {", in: overview)
        expect(!control.contains("Gateway Status") && !control.contains("provenance"),
               "gateway diagnostics must not sit inside the reachability branch")
        let quickActions = try body(of: "private var quickActionsCard: some View {", in: overview)
        expect(quickActions.contains("arguments: [\"status\"], category: \"info\""),
               "Quick Actions must offer Gateway Status")
        expect(quickActions.contains("arguments: [\"provenance\", \"show\"], category: \"info\""),
               "Quick Actions must offer gateway provenance")

        // The first-run Review says when the gateway start follows the listed commands.
        expect(firstRun.contains("case .review: startGateway"),
               "the Review description must depend on Start gateway automatically")
        expect(firstRun.contains("The gateway is then started or restarted"),
               "the Review description must name the gateway start that follows setup")

        // Search filters Policy and Runtime destinations instead of hiding them.
        expect(!setup.contains("if wizardSearch.isEmpty {"),
               "a search must not hide every Policy and Runtime destination")
        expect(setup.contains("if policyDestinationsVisible {"),
               "the Policy and Runtime section must show when a destination matches")
        expect(setup.contains("wizardGroups.isEmpty, !policyDestinationsVisible"),
               "No setup areas match must account for matching destinations")
        for destination in ["routingDestination", "runtimeControlsDestination", "substrateDestination", "redactionDestination"] {
            expect(setup.contains("if destinationMatches(Self.\(destination))"),
                   "\(destination) must be filtered by the search")
        }

        // Runtime panels: version detection reloads, and no exit leaves the spinner.
        expect(runtime.contains("private var readKey: String { \"\\(appState.installationGeneration)|\\(available)|"),
               "the panel load key must include runtime availability")
        let load = try body(of: "@MainActor private func load() async {", in: runtime)
        let reset = load.range(of: "unappliedReads = 0; loading = false")?.lowerBound
        let early = load.range(of: "guard available, area != .controls else { return }")?.lowerBound
        expect(reset != nil && early != nil && reset! < early!,
               "load() must clear loading before its unavailable-runtime return")

        // "Applying" shows only while polling runs; a failed poll is not "Applying".
        expect(runtime.contains("Text(routingApplyState(applying: applying, health: health))"),
               "the routing apply line must come from routingApplyState")
        let apply = try body(of: "private func routingApplyState(applying: Bool, health: [String: Any]) -> String {", in: runtime)
        let sixReads = apply.range(of: "if unappliedReads >= 6 {")?.lowerBound
        let polling = apply.range(of: "if loading { return \"Applying:")?.lowerBound
        let unknown = apply.range(of: "Not confirmed:")?.lowerBound
        expect(sixReads != nil && polling != nil && unknown != nil && sixReads! < polling! && polling! < unknown!,
               "six reads say Not applied, an active poll says Applying, and a stopped poll says Not confirmed")
        expect(apply.contains("guard applying else { return \"Gateway: "),
               "an applied change keeps the gateway state line")

        print("OperatorSurfaceGuardContractTests passed")
    }

    private static func source(_ root: URL, _ path: String) throws -> String {
        try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    /// The text from `start` up to `end` (a function with a multi-line signature).
    private static func between(_ start: String, _ end: String, in source: String) throws -> String {
        guard let from = source.range(of: start),
              let to = source.range(of: end, range: from.upperBound..<source.endIndex) else {
            throw TestError("missing \(start) .. \(end)")
        }
        return String(source[from.upperBound..<to.lowerBound])
    }

    /// The brace-balanced body after `signature`.
    private static func body(of signature: String, in source: String) throws -> String {
        guard let start = source.range(of: signature) else { throw TestError("missing \(signature)") }
        var depth = 1
        var index = start.upperBound
        while index < source.endIndex {
            switch source[index] {
            case "{": depth += 1
            case "}":
                depth -= 1
                if depth == 0 { return String(source[start.upperBound..<index]) }
            default: break
            }
            index = source.index(after: index)
        }
        throw TestError("unbalanced \(signature)")
    }

    private static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            fputs("FAILED: \(message)\n", stderr)
            exit(1)
        }
    }

    private struct TestError: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }
}
