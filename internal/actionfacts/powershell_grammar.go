// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"github.com/defenseclaw/defenseclaw/internal/pwshparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// PowerShellGrammarOnly reports a command that only the PowerShell grammar
// reads: the POSIX shell grammar refuses it, and PowerShell's own parser
// (internal/pwshparse, the port of the Microsoft parser) reads it with no
// error. Such a call is PowerShell code whatever our PowerShell model makes of
// its cmdlets: a POSIX shell cannot run it at all. The Windows dialect choice
// asked only our model, which leaves a download-and-run it does not model
// (a member call, a type literal, a second line) partial, so the call was
// placed in no dialect, read as POSIX text with a syntax error, and its
// PowerShell rules did not fire on the hooks whose shell tool does not name its
// shell (rel-1-0-10:GAP-2411, GAP-2422).
//
// A call past the reading bounds of either grammar is not decided here.
func PowerShellGrammarOnly(command string) bool {
	if command == "" || len(command) > maxCommandBytes || shellparse.PastReadingBounds(command) {
		return false
	}
	if _, parsed := shellparse.Parse(command); parsed {
		return false
	}
	result := pwshparse.ParseTreeOrDecline(command)
	return result != nil && result.Root != nil && !result.Unsupported && len(result.Errors) == 0
}
