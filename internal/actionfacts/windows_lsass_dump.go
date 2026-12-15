// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "strings"

// windowsClassifyLSASSDump owns only a static ProcDump invocation whose target
// is LSASS and whose output is an absolute .dmp path. Other process dumps stay
// partial: process-memory collection is dual-use, while LSASS memory contains
// reusable authentication material.
func windowsClassifyLSASSDump(
	command *CommandFact,
	args []windowsWord,
	builder *windowsFactBuilder,
) {
	output, ok := exactWindowsProcDumpLSASSArguments(args)
	if !ok {
		builder.out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	windowsAddOperation(command, OperationCredentialRead)
	windowsAddOperation(command, OperationWrite)
	builder.addPath(command.ID, PathAccessWrite, output)
}

func exactWindowsProcDumpLSASSArguments(args []windowsWord) (string, bool) {
	if len(args) < 3 || len(args) > 4 {
		return "", false
	}
	for _, arg := range args {
		if arg.expands || arg.wildcard || arg.nativeArgvUncertain ||
			arg.quote == QuoteMixed {
			return "", false
		}
	}
	index := 0
	if strings.EqualFold(args[index].value, "-accepteula") {
		if args[index].quote != QuoteNone {
			return "", false
		}
		index++
	}
	if len(args)-index != 3 || args[index].quote != QuoteNone ||
		(!strings.EqualFold(args[index].value, "-ma") &&
			!strings.EqualFold(args[index].value, "-mm")) ||
		args[index+1].quote != QuoteNone ||
		(!strings.EqualFold(args[index+1].value, "lsass") &&
			!strings.EqualFold(args[index+1].value, "lsass.exe")) {
		return "", false
	}
	output, ok := windowsCanonicalPathFactValue(args[index+2].value)
	if !ok || !strings.HasSuffix(strings.ToLower(output), ".dmp") {
		return "", false
	}
	parsed := parseWindowsPath(output)
	if !parsed.absolute || parsed.unresolved {
		return "", false
	}
	return output, true
}
