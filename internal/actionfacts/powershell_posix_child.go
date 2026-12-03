// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "strings"

// readPowerShellPOSIXChildren follows a literal native shell invocation after
// PowerShell has established the executable and its argv boundaries. The
// child is parsed in its own grammar; later path projection maps MSYS drive
// mounts when the trusted working directory is a Windows path.
func readPowerShellPOSIXChildren(out *parseOutput) {
	parents := append([]CommandFact(nil), out.commands...)
	for _, parent := range parents {
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		if !parent.ArgvComplete || len(parent.Argv) < 2 {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if (!invocation.valid && !invocation.startupInput) ||
			invocation.mode != posixShellModeCommand || invocation.noExec ||
			invocation.commandIndex < 0 ||
			invocation.commandIndex >= len(parent.Argv) ||
			strings.TrimSpace(parent.Argv[invocation.commandIndex]) == "" {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		child := parsePOSIX(parent.Argv[invocation.commandIndex], out.nextID, 1)
		if invocation.startupInput {
			out.markPartial(IssueUnsupportedConstruct)
		}
		// A nested parser cannot make an uncertain outer native invocation exact.
		if child.status == StatusInvalid || child.status == StatusLimitExceeded {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		child.dialect = out.dialect
		attachStructuredChild(out, parent, child)
	}
}

// HasPowerShellPOSIXLauncher covers a static shell name even when its command
// string is dynamic. Such a call has no child facts and remains unresolved.
func HasPowerShellPOSIXLauncher(facts Facts) bool {
	if facts.Parse.Dialect != DialectPowerShell {
		return false
	}
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.Dialect != DialectPowerShell || command.Executable == "" {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
		if program == "bash" || program == "sh" {
			return true
		}
	}
	return false
}
