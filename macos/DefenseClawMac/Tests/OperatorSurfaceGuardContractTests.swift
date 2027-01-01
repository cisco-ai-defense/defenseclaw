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
        // one synchronous main-actor claim, taken before the Task is scheduled,
        // that the installer reads before it takes ownership.
        let refusalBody = try body(of: "private var gatewayLifecycleClaimRefusal: String? {", in: state)
        expect(refusalBody.contains("if installerState.isBusy {") && refusalBody.contains("if installationBindInProgress {"),
               "a lifecycle claim must be refused while install.sh runs and while an installation bind runs")
        let claimBody = try body(of: "private func claimGatewayLifecycle() -> String? {", in: state)
        let refuse = claimBody.range(of: "if let refusal = gatewayLifecycleClaimRefusal {")?.lowerBound
        let take = claimBody.range(of: "gatewayLifecycleCommandsInFlight += 1")?.lowerBound
        expect(refuse != nil && take != nil && refuse! < take!,
               "claimGatewayLifecycle must apply the refusal rule, then take the claim")
        expect(!claimBody.contains("await") && claimBody.contains("notify("),
               "the claim is synchronous and a refusal tells the user why")
        // The bind side of the same rule: no rebind while a claim is held.
        let bindEntry = try between("private func bindSelectedInstallation(", "installationBindInProgress = true", in: state)
        let bindGuard = bindEntry.range(of: "guard gatewayLifecycleCommandsInFlight == 0 || initialTarget == installationContext else { return }")?.lowerBound
        let pendingPath = bindEntry.range(of: "if installationBindInProgress {")?.lowerBound
        expect(bindGuard != nil && pendingPath != nil && bindGuard! < pendingPath!,
               "bindSelectedInstallation must refuse a rebind while a lifecycle claim is held, before queuing or starting it")
        if let bindGuard {
            expect(!bindEntry[bindEntry.startIndex..<bindGuard].contains("await"),
                   "the bind admission must not suspend before it reads the claim")
        }
        let switchAllowed = try body(of: "var installationContextSwitchAllowed: Bool {", in: state)
        expect(switchAllowed.contains("gatewayLifecycleCommandsInFlight == 0"),
               "an installation switch must wait for a held lifecycle claim")
        let releaseBody = try body(of: "private func releaseGatewayLifecycle() {", in: state)
        expect(releaseBody.contains("gatewayLifecycleCommandsInFlight -= 1"), "releaseGatewayLifecycle must drop the claim")
        let lifecycle = try body(of: "func runGatewayLifecycle(_ action: String) {", in: state)
        let claimed = lifecycle.range(of: "guard claimGatewayLifecycle() == nil else { return }")?.lowerBound
        let task = lifecycle.range(of: "Task {")
        expect(claimed != nil && task != nil && claimed! < task!.lowerBound,
               "runGatewayLifecycle must take the claim before the Task is scheduled")
        if let task {
            let taskBody = lifecycle[task.upperBound...]
            let released = taskBody.range(of: "defer { releaseGatewayLifecycle() }")?.lowerBound
            let runs = taskBody.range(of: "await runCommand(")?.lowerBound
            expect(released != nil && runs != nil && released! < runs!,
                   "the Task must release the claim when the command finishes")
            expect(taskBody.contains("gatewayLifecycleClaimed: true"),
                   "the Task must tell runCommand that the claim is already held")
            // A refusal before Activity starts must reach the user.
            expect(!taskBody.contains("_ = await runCommand("), "runGatewayLifecycle must not discard the result")
            let shown = taskBody.range(of: "if result.refusedBeforeStart {")
            expect(shown != nil && taskBody[shown!.upperBound...].prefix(160).contains("notify(title: \"DefenseClaw\", body: result.output"),
                   "runGatewayLifecycle must post a refusal that returned before Activity started")
        }
        let run = try between("func runCommand(", "func configureDetectedConnector", in: state)
        let ownClaim = run.range(of: "if claimedHere, let refusal = claimGatewayLifecycle() {")?.lowerBound
        let ownRelease = run.range(of: "defer { if claimedHere { releaseGatewayLifecycle() } }")?.lowerBound
        let dispatch = run.range(of: "await activity.run(")?.lowerBound
        expect(run.contains("let claimedHere = gatewayLifecycle && !gatewayLifecycleClaimed"),
               "runCommand must claim lifecycle commands that arrive without a claim")
        expect(ownClaim != nil && ownRelease != nil && dispatch != nil && ownClaim! < ownRelease! && ownRelease! < dispatch!,
               "runCommand must claim, then arrange the release, before dispatching")
        if let ownClaim {
            expect(!run[run.startIndex..<ownClaim].contains("await"),
                   "runCommand must claim before its first suspension")
        }
        // Every refusal runCommand returns before dispatch is marked as such.
        if let dispatch {
            let early = run[run.startIndex..<dispatch]
            let refusals = early.components(separatedBy: "return CLIResult(").count - 1
            let marked = early.components(separatedBy: "refusedBeforeStart: true").count - 1
            expect(refusals > 0 && refusals == marked,
                   "each early runCommand refusal must set refusedBeforeStart (\(marked) of \(refusals))")
        }
        let cliRunner = try source(root, "DefenseClawMac/DataLayer/CLIRunner.swift")
        expect(cliRunner.contains("var refusedBeforeStart: Bool = false"), "CLIResult must carry refusedBeforeStart")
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

        let visualSettings = try source(root, "DefenseClawMac/Features/VisualMonitoringSettings.swift")
        expect(visualSettings.contains(#"Text(rule.isActive ? "Active" : "Inactive")"#) &&
               visualSettings.contains(#"Toggle("Rule \(number) active", isOn: $rule.isActive)"#) &&
               visualSettings.contains(#".accessibilityLabel("Rule \(number) active")"#),
               "Visual rule switches must show the draft state and keep a stable accessibility label")
        let visualRules = try body(of: "private var visualRulesSection: some View {", in: visualSettings)
        expect(visualRules.contains("if !hasUnfinishedRules && draftRules != appState.visualMonitoringRules {") &&
               !visualRules.contains("automaticOptionsChanged"),
               "Rule edits must be saveable independently of pending TypeSafe or Skydive settings")
        let visualSetup = try body(of: "private var visualSetupSection: some View {", in: visualSettings)
        expect(visualSetup.contains(#"Text("TypeSafe API key")"#) &&
               visualSetup.contains(#"SecureField("TypeSafe API key", text: $apiKey, prompt:"#) &&
               visualSetup.contains(".textFieldStyle(.roundedBorder)"),
               "The TypeSafe key needs a persistent label and a bordered secure field with a prompt")

        try checkSkydiveMonitoringControls(in: state)
        try checkAuthenticatedSkydiveStop(in: root)
        print("OperatorSurfaceGuardContractTests passed")
    }

    private static func checkSkydiveMonitoringControls(in state: String) throws {
        let reconcile = try body(of: "private func updateSkydiveCapture() async {", in: state)
        guard let waitForStop = reconcile.range(of: "await visualMonitor.waitForStop()"),
              let hold = reconcile.range(of: "guard !visualMonitor.holdingDesktop else { return }"),
              let endUnauthorized = reconcile.range(of: "await visualMonitor.stopIfAutomaticAuthorizationEnded()"),
              let authorization = reconcile.range(of: "guard let authorization = skydiveCaptureAuthorization") else {
            expect(false, "Skydive reconciliation must await teardown and preserve a desktop hold")
            return
        }
        expect(waitForStop.upperBound <= hold.lowerBound && hold.upperBound <= endUnauthorized.lowerBound &&
               endUnauthorized.upperBound <= authorization.lowerBound &&
               reconcile.contains("self?.skydiveCaptureAuthorization == authorization ? authorization.process : nil"),
               "Skydive reconciliation must preserve the hold and bind capture to one verified process")

        let menu = try body(of: "func stopVisualMonitoring() async {", in: state)
        let holdRoute = try body(of: "if visualMonitor.holdingDesktop || !visualMonitor.isAutomatic {", in: menu)
        expect(holdRoute.contains("await visualMonitor.stop()") && !holdRoute.contains("disableVisualMonitoring()"),
               "the menu control must focus the authenticated review while the desktop is held")
    }

    private static func checkAuthenticatedSkydiveStop(in root: URL) throws {
        let settings = try source(root, "DefenseClawMac/Features/SkydiveTaskControlView.swift")
        expect(settings.contains("LabeledContent(\"Stop control\"") && settings.contains("if status == .stopAvailable {") &&
               settings.contains("SkydiveTaskControl.requestStop()") && !settings.contains("requestStopAndWait"),
               "Skydive settings must present Stop control availability")
        let review = try source(root, "DefenseClawMac/Features/VisualMatchReview.swift")
        expect(review.contains("showSkydiveStop ? \"Approve and continue task\" : \"Resume desktop clicks\"") &&
               review.contains("skydiveStopButton.title = \"Cancel task\""),
               "Skydive review must present explicit approval and cancellation actions")
        let monitor = try source(root, "DefenseClawMac/DataLayer/VisualMonitor.swift")
        expect(monitor.contains("classify(image: image") && monitor.contains("apply(result, image: image, foregroundPID: foregroundPID)") &&
               monitor.contains("showDesktopHold(for: newMatches, image: image)") && monitor.contains("matchedImage: image"),
               "The hold must preview the same image that was classified")
        let apply = try body(of: "private func apply(_ result: VisualJevResult, image: CGImage, foregroundPID: pid_t) async -> Bool {", in: monitor)
        expect(apply.contains("let newMatches = matches.subtracting(previousMatches)") &&
               apply.components(separatedBy: "showDesktopHold(").count == 2 &&
               apply.contains("return await showDesktopHold(for: newMatches, image: image)"),
               "Simultaneous new matches must share one hold")
        let hold = try body(of: "private func showDesktopHold(for matches: Set<String>, image: CGImage) async -> Bool {", in: monitor)
        expect(hold.contains(#"rules.filter { matches.contains($0.id) }.map(\.prompt)"#),
               "The shared hold must show every matched condition")
        expect(hold.contains("skydiveProcess: automaticSkydive?()"),
               "Only a hold with an authorized Skydive process may offer Skydive task controls")
        try checkVisualHoldResume(in: monitor, hold: hold, apply: apply)
        try checkVisualConnectionRecovery(in: monitor)
        let prepare = try body(of: "@objc private func requestSkydiveStop() {", in: review)
        guard let snapshot = prepare.range(of: "Task.detached { SkydiveTaskControl.prepareStop(for: skydiveProcess) }"),
              let authenticated = prepare.range(of: "self.authenticate(reason:") else {
            expect(false, "Skydive Stop must verify the process and require owner authentication")
            return
        }
        let control = try source(root, "DefenseClawMac/DataLayer/SkydiveTaskControl.swift")
        let inspection = try body(of: "nonisolated static func prepareStop(for expected: ProcessIdentity) -> StopPreparation {", in: control)
        expect(prepare.contains("guard let skydiveProcess, !skydiveStopButton.isHidden else { return }") &&
               inspection.contains("inspect(expected: expected)") && snapshot.upperBound < authenticated.lowerBound &&
               prepare.contains("case .ready(let process):") && prepare.contains("$0.sendSkydiveStop(for: process)") &&
               !prepare.contains("onDecision"),
               "Skydive Stop must capture the verified process before owner authentication and preserve the hold if unavailable")
        let recheck = try body(of: "if onlyCheckingAvailability {", in: prepare)
        expect(prepare.contains("let onlyCheckingAvailability = skydiveStopNeedsRecheck") &&
               recheck.contains("setSkydiveStopNeedsRecheck(false)") && recheck.contains("return") &&
               !recheck.contains("authenticate(") && !recheck.contains("sendSkydiveStop"),
               "Checking Stop availability must restore a separate Cancel action without sending Stop or authenticating")
        let stop = try body(of: "private func sendSkydiveStop(for process: SkydiveTaskControl.ProcessIdentity) {", in: review)
        expect(stop.contains("await SkydiveTaskControl.requestStopAndWait(for: process)") &&
               stop.contains("self.showSkydiveStopResult(result)") && !stop.contains("onDecision"),
               "Skydive Stop must check the result for the authenticated process")
        let feedback = try body(of: "private func showSkydiveStopResult(_ result: SkydiveTaskControl.StopResult) {", in: review)
        let stopped = try between("case .stopped:", "case .alreadyIdle:", in: feedback)
        let alreadyIdle = try between("case .alreadyIdle:", "case .requested:", in: feedback)
        let verified = try body(of: "nonisolated static func requestStopAndWait(for process: ProcessIdentity) async -> StopResult {", in: control)
        expect(stopped.contains("onDecision(.taskCancelled)") && alreadyIdle.contains("onDecision(.taskAlreadyIdle)") &&
               feedback.components(separatedBy: "onDecision(").count == 3 &&
               verified.contains("hasIdleControls(for: process)") && verified.contains("if idle && wasIdle") &&
               verified.contains("return result == .requested ? .stopped : .alreadyIdle") &&
               monitor.contains("Skydive was already idle. Desktop control returned."),
               "Only corroborated idle controls may release the hold on the existing authentication, with a receipt that distinguishes dispatch")
        let requested = try between("case .requested:", "case .noStopAvailable:", in: feedback)
        let offerReturn = try body(of: "private func offerReturnToDesktop() {", in: review)
        let resume = try body(of: "@objc private func requestResume() {", in: review)
        expect(requested.contains("Cancellation requested in Skydive. Foreground input remains held.") &&
               requested.contains("skydiveStopButton.isHidden = true") && requested.contains("offerReturnToDesktop()") &&
               offerReturn.contains("resumeButton.title = \"Return to desktop\"") && resume.contains("authenticate(reason:"),
               "An accepted Stop without a verified result must preserve the hold and offer authenticated return")
        let retry = try body(of: "private func showSkydiveStopRetry(_ message: String) {", in: review)
        expect(feedback.contains("No cancellation request was sent.") &&
               feedback.contains("Could not confirm cancellation in Skydive.") &&
               retry.contains("setSkydiveStopNeedsRecheck(true)") && retry.contains("offerReturnToDesktop()") &&
               review.contains("needsRecheck ? \"Check Stop availability\" : \"Cancel task\""),
               "A failed cancellation must give explicit feedback with a read-only recheck and an authenticated return")
    }

    private static func checkVisualHoldResume(in monitor: String, hold: String, apply: String) throws {
        let resume = try between("private func resolveDesktopHold(", "case .stop:", in: monitor)
        let follow = try body(of: "private func followPointer(session: UUID) async {", in: monitor)
        let foreground = try body(of: "private var externalForegroundApplication: NSRunningApplication? {", in: monitor)
        expect(hold.contains("let returnApplication = externalForegroundApplication") &&
               resume.contains("if let application, !application.isTerminated") &&
               resume.contains("NSApp.yieldActivation(to: application)") &&
               follow.contains("if resumingDesktopCapture && externalForegroundApplication == nil") &&
               follow.contains("if changedDisplay { previousMatches = [] }"),
               "An approved hold should restore the prior app and preserve matches on the same display")
        let receive = try body(of: "private func receive(_ frame: VisualFrame) {", in: monitor)
        let result = try between("let result = try await VisualJevClient().classify", "let accepted = await apply", in: monitor)
        expect(foreground.contains("app.processIdentifier != ProcessInfo.processInfo.processIdentifier") &&
               receive.contains("guard let foregroundPID = externalForegroundApplication?.processIdentifier") &&
               result.contains("guard externalForegroundApplication?.processIdentifier == foregroundPID else") &&
               apply.contains("previousMatches.subtract(noMatches)"),
               "DefenseClaw or a stale foreground frame must not rearm rules, while an external nonmatch can")
        let cancel = try body(of: "if decision != .resume, let displayID {", in: resume)
        expect(hold.contains("heldMatches: matches") && cancel.contains("heldMatches.union(cancelledHold?.rules ?? [])") &&
               apply.contains("matches.subtracting(previousMatches).subtracting(cancelledHold?.rules ?? [])"),
               "Only a verified cancellation should suppress the rules from its own hold")
        expect(apply.contains("cancelledHold.rules.intersection(noMatches)") &&
               apply.contains("max(cancelledHold.settlesAt, clock.now + .seconds(1))") &&
               receive.contains("changedFrame || clear.foregroundPID != foregroundPID") &&
               receive.contains("changedFrame, clear.foregroundPID == foregroundPID, clock.now >= clear.readyAt") &&
               receive.contains("cancelledHold?.rules.subtract(clear.rules)"),
               "A single current nonmatch should rearm after settling while a transient frame or focus change should not")
        let clearFrameWork = try body(of: "private func clearFrameWork() {", in: monitor)
        expect(follow.contains("display.id != cancelledHold.displayID") &&
               clearFrameWork.contains("cancellationClear = nil") && !clearFrameWork.contains("cancelledHold = nil"),
               "A capture restart should discard unconfirmed clears and preserve cancellation on the same display")
    }

    private static func checkVisualConnectionRecovery(in monitor: String) throws {
        let transient = try body(of: "private static func isTransientJevFailure(_ error: Error) -> Bool {", in: monitor)
        expect(transient.contains("case .timedOut, .connectionFailed: true") && transient.contains("default: false"),
               "Only a TypeSafe timeout or connection failure may retry")
        let send = try body(of: "private func sendNext() {", in: monitor)
        let retry = try body(of: "if !hasRetriedTransientFailure, Self.isTransientJevFailure(error) {", in: send)
        expect(send.contains("request == nil") &&
               retry.contains("hasRetriedTransientFailure = true") &&
               retry.contains("try? await clock.sleep(for: .seconds(1))") &&
               retry.contains("guard !Task.isCancelled, generation == session, captureRevision == revision else { return }") &&
               retry.contains("request = nil") && retry.contains("sendNext()") && !retry.contains("VisualJevKey"),
               "One cancellable retry should use the existing session and return to the guarded sender")
        expect(retry.contains("if pending?.foregroundPID != currentForegroundPID { pending = nil }") &&
               retry.contains("if pending == nil, currentForegroundPID == foregroundPID { pending = pendingFrame }") &&
               send.contains("hasRetriedTransientFailure = false") && send.contains("TypeSafe check failed."),
               "Retry should prefer the newest eligible frame and stop if recovery fails")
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
