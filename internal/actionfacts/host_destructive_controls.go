// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts


func classifyPOSIXHostHalt(out *parseOutput, command *CommandFact) {
	if !requireCommandDialect(out, command, DialectPOSIX, DialectArgv) {
		return
	}
	if command.ArgvComplete && len(command.Argv) == 2 &&
		staticArguments(command.Arguments) &&
		(command.Argv[1] == "-p" || command.Argv[1] == "-r") {
		addOperation(command, OperationConfigChange)
		return
	}
	out.markPartial(IssueUnknownOperandGrammar)
}

// classifyMacOSUnifiedLog owns only the closed destructive form of the macOS
// unified logging CLI. Other `log` subcommands remain unsupported because
// their argument grammars are unrelated to this proof.
func classifyMacOSUnifiedLog(out *parseOutput, command *CommandFact) {
	if !requireCommandDialect(out, command, DialectPOSIX, DialectArgv) {
		return
	}
	if exactMacOSUnifiedLogEraseArgv(command.Argv) &&
		staticArguments(command.Arguments) {
		addOperation(command, OperationDelete)
		addOperation(command, OperationPolicyBypass)
		return
	}
	out.markPartial(IssueUnknownOperandGrammar)
}

func exactMacOSUnifiedLogEraseArgv(argv []string) bool {
	return len(argv) == 3 && argv[0] == "log" && argv[1] == "erase" &&
		argv[2] == "--all"
}

func staticArguments(arguments []ArgumentFact) bool {
	for _, argument := range arguments {
		if argument.Expands || argument.StaticGlob != "" {
			return false
		}
	}
	return true
}
