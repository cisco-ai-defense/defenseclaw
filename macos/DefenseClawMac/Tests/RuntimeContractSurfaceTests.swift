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

@main
enum RuntimeContractSurfaceTests {
    static func main() {
        precondition(CommandRegistry.all.count == CommandRegistry.sourceCount, "registry count mismatch")
        precondition(Set(CommandRegistry.all.map(\.id)).count == CommandRegistry.all.count, "command IDs must be unique")

        let titles = CommandRegistry.all.map(\.title)
        precondition(Set(titles).count == titles.count, "command titles must be unique")
        precondition(titles.contains("setup amp"), "Amp setup command is missing")
        precondition(titles.contains("setup kiro"), "Kiro setup command is missing")
        precondition(titles.contains("setup cowork"), "Cowork setup command is missing")
        precondition(!titles.contains("setup omnigent") && !titles.contains("setup openhands"), "retired connector setup commands remain")
        precondition(titles.contains("setup galileo"), "Galileo setup command is missing")
        // `keys set` secret transport (runtime 1.0.0+ documents --value-stdin).
        let keysSetArgv = ["keys", "set", "OPENAI_API_KEY"]
        precondition(SecretStandardInputTransport.arguments(keysSetArgv, binary: "defenseclaw", standardInput: "s", runtimeVersion: "1.0.3")
                     == keysSetArgv + ["--value-stdin"], "runtime 1.0.3 must receive --value-stdin")
        precondition(SecretStandardInputTransport.arguments(keysSetArgv, binary: "defenseclaw", standardInput: "s", runtimeVersion: "0.8.10")
                     == keysSetArgv, "runtime 0.8.10 keeps the prompt-fallback transport")
        precondition(SecretStandardInputTransport.arguments(keysSetArgv, binary: "defenseclaw", standardInput: "s", runtimeVersion: nil)
                     == keysSetArgv, "an unknown runtime version must not add --value-stdin")
        precondition(SecretStandardInputTransport.arguments(keysSetArgv, binary: "defenseclaw", standardInput: nil, runtimeVersion: "1.0.3")
                     == keysSetArgv, "no stdin secret, no flag")
        precondition(SecretStandardInputTransport.arguments(keysSetArgv + ["--value-stdin"], binary: "defenseclaw", standardInput: "s", runtimeVersion: "1.0.3")
                     == keysSetArgv + ["--value-stdin"], "the flag is never appended twice")
        precondition(SecretStandardInputTransport.arguments(["keys", "list"], binary: "defenseclaw", standardInput: "s", runtimeVersion: "1.0.3")
                     == ["keys", "list"], "only keys set carries the flag")
        precondition(titles.contains("config show effective observability"), "effective observability command is missing")
        precondition(titles.contains("observability plan"), "observability plan command is missing")
        precondition(!titles.contains("setup observability migrate-splunk"), "retired migrate-splunk command remains")
        precondition(!titles.contains("setup redaction"), "retired setup redaction command remains")

        let bundledTitles = CommandRegistry.paletteCommands(supportedSetupCommands: []).map(\.title)
        precondition(!bundledTitles.contains("setup amp"), "runtime 0.8.10 must not expose setup amp")
        precondition(!bundledTitles.contains("setup kiro"), "runtimes without Kiro must not expose setup kiro")
        precondition(!bundledTitles.contains("setup cowork"), "runtimes without Cowork must not expose setup cowork")
        let unknownTitles = CommandRegistry.paletteCommands(supportedSetupCommands: nil).map(\.title)
        precondition(!unknownTitles.contains("setup kiro"), "unknown setup capability must fail closed")
        let futureTitles = CommandRegistry.paletteCommands(supportedSetupCommands: ["amp"]).map(\.title)
        precondition(!bundledTitles.contains("agent discovery runtime scan"), "unknown runtime capability must fail closed")
        let runtimeTitles = CommandRegistry.paletteCommands(
            supportedSetupCommands: [], supportedRuntimeCommands: ["scan"]
        ).map(\.title)
        precondition(runtimeTitles.contains("agent discovery runtime scan"), "supported Runtime scan is exposed")
        precondition(!runtimeTitles.contains("agent discovery runtime enable"), "each Runtime command is gated independently")
        precondition(futureTitles.contains("setup amp"), "runtimes reporting Amp may expose setup amp")
        precondition(!futureTitles.contains("setup kiro"), "Amp support must not imply Kiro support")
        let kiroTitles = CommandRegistry.paletteCommands(supportedSetupCommands: ["kiro"]).map(\.title)
        precondition(kiroTitles.contains("setup kiro"), "runtimes reporting Kiro may expose setup kiro")
        precondition(!kiroTitles.contains("setup amp"), "Kiro support must not imply Amp support")
        precondition(command(titled: "setup kiro").arguments == ["setup", "kiro", "--yes"])
        let setupCommands = CommandRegistry.setupCommands(from: """
        Usage: defenseclaw setup [OPTIONS] [COMMAND] [ARGS]...

        Commands:
          amp          Configure Amp.
          kiro         Configure Kiro.
                       Wrapped description text must not become a command.
        """)
        precondition(setupCommands == ["amp", "kiro"], "setup help capabilities must parse exactly")

        let galileo = command(titled: "setup galileo")
        precondition(galileo.requiresTerminal, "interactive Galileo setup must be terminal-only")

        let keysSet = command(titled: "keys set")
        precondition(keysSet.acceptsSecretInput, "keys set must use hidden stdin")
        let secret = "credential-value-that-must-not-enter-argv"
        let invocation = try! keysSet.invocation(
            extraArguments: ["GALILEO_API_KEY"],
            secretInput: secret
        )
        precondition(invocation.arguments == ["keys", "set", "GALILEO_API_KEY"])
        precondition(invocation.standardInput == secret)
        precondition(!invocation.arguments.contains(secret), "credential leaked into argv")

        let alertInvocation = try! command(titled: "alerts acknowledge").invocation(
            extraArguments: ["--severity", "HIGH"],
            secretInput: ""
        )
        precondition(alertInvocation.standardInput == AlertDispositionCommand.confirmationInput)
        precondition(alertInvocation.arguments == ["alerts", "acknowledge", "--severity", "HIGH"])

        let steerEnable = command(titled: "guardrail steer enable")
        precondition(steerEnable.acceptsArguments && !steerEnable.requiresInput, "steering takes an optional entry ID")
        for extra in [[], ["STEER-SUDO", "--connector", "codex"]] {
            let plan = try? steerEnable.executionPlan(extraArguments: extra)
            precondition(plan?.arguments == ["guardrail", "steer", "enable"] + extra)
        }
        precondition(command(titled: "skill search").acceptsArguments && !command(titled: "version").acceptsArguments)

        let directAlertInvocation = AlertDispositionCommand.acknowledge(severity: "HIGH")
        precondition(directAlertInvocation.arguments == alertInvocation.arguments)
        precondition(directAlertInvocation.standardInput == "y")

        print("Runtime contract surface tests passed")
    }

    private static func command(titled title: String) -> CommandDefinition {
        guard let result = CommandRegistry.all.first(where: { $0.title == title }) else {
            preconditionFailure("missing command: \(title)")
        }
        return result
    }
}
