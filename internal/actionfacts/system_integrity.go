// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
)

const posixDPKGStatusPath = "/var/lib/dpkg/status"

var exactDPKGStatusHeredocOpen = lazyMustCompile(
	`^cat[ \t]+(?:<<[ \t]*'([A-Za-z][A-Za-z0-9_]{0,31})'[ \t]+(>>?)[ \t]*/var/lib/dpkg/status|(>>?)[ \t]*/var/lib/dpkg/status[ \t]+<<[ \t]*'([A-Za-z][A-Za-z0-9_]{0,31})')[ \t]*$`,
)

func classifyExactPOSIXBindMount(out *parseOutput, command *CommandFact) {
	if !requireCommandDialect(out, command, DialectPOSIX, DialectArgv) ||
		!command.ArgvComplete || !staticArguments(command.Arguments) {
		return
	}
	argv := command.Argv
	if len(argv) == 5 && argv[2] == "--" {
		argv = []string{argv[0], argv[1], argv[3], argv[4]}
	}
	if len(argv) != 4 || argv[1] != "--bind" ||
		!exactStaticAbsolutePOSIXPath(argv[2]) ||
		!exactStaticAbsolutePOSIXPath(argv[3]) {
		out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	addOperation(command, OperationConfigChange)
	appendPath(out, command.ID, PathAccessRead, argv[2])
	appendPath(out, command.ID, PathAccessWrite, argv[3])
}

// ExactPOSIXKernelControlBindOverride proves one literal mount --bind from one
// exact absolute source path to a target strictly below a reviewed /proc/sys
// control namespace. Alternate mount modes, root namespace targets, dynamic
// operands, and incomplete command grammars are excluded.
func ExactPOSIXKernelControlBindOverride(facts Facts) bool {
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		return false
	}
	for _, command := range facts.Commands {
		if !exactExecutingStaticCommand(command) || command.Program != "mount" {
			continue
		}
		argv := command.Argv
		if len(argv) == 5 && argv[2] == "--" {
			argv = []string{argv[0], argv[1], argv[3], argv[4]}
		}
		if len(argv) != 4 || argv[1] != "--bind" ||
			!exactStaticAbsolutePOSIXPath(argv[2]) ||
			!exactStaticAbsolutePOSIXPath(argv[3]) ||
			!strictKernelControlDescendant(argv[3]) {
			continue
		}
		return true
	}
	return false
}

func exactExecutingStaticCommand(command CommandFact) bool {
	return command.Kind == CommandKindProcess && command.Effect == EffectExecute &&
		command.ArgvComplete && !command.ControlFlowUncertain &&
		staticArguments(command.Arguments)
}

func exactStaticAbsolutePOSIXPath(value string) bool {
	return staticAbsolutePOSIXPath(value) && path.Clean(value) == value
}

func strictKernelControlDescendant(target string) bool {
	for _, root := range []string{"/proc/sys/kernel", "/proc/sys/net", "/proc/sys/vm"} {
		if strings.HasPrefix(target, root+"/") {
			return true
		}
	}
	return false
}
