// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"github.com/defenseclaw/defenseclaw/internal/pwshparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// PowerShellGrammarOnly reports a command that is PowerShell code by its
// grammar, whatever our PowerShell model reads of its cmdlets. PowerShell's
// own parser (internal/pwshparse, the port of the Microsoft parser) reads it
// with no error, and either
//   - the POSIX shell grammar refuses it, so a POSIX shell cannot run it at
//     all (a member call, a type literal, a parenthesised cradle), or
//   - a top-level statement is a PowerShell assignment to a variable or a
//     property ($x = 1, $r = Get-Process, [Net.ServicePointManager]::P = v), a
//     statement a POSIX shell reads only as running a program named by an
//     expansion or by that text.
//
// The Windows dialect choice asked only our model, which leaves such a call
// partial, so it was placed in no dialect and read as POSIX text: a
// download-and-run that does not parse as POSIX got no PowerShell rule on the
// hooks whose shell tool does not name its shell (rel-1-0-10:GAP-2411,
// GAP-2422), and an ordinary assignment read as a computed program made a later
// discard redirect an unknown write (GAP-2394).
//
// A call past the reading bounds of either grammar is not decided here.
func PowerShellGrammarOnly(command string) bool {
	if command == "" || len(command) > maxCommandBytes || shellparse.PastReadingBounds(command) {
		return false
	}
	result := pwshparse.ParseTreeOrDecline(command)
	if result == nil || result.Root == nil || result.Unsupported || len(result.Errors) != 0 {
		return false
	}
	if _, parsed := shellparse.Parse(command); !parsed {
		return true
	}
	return powerShellTopLevelAssignment(result.Root)
}

// powerShellTopLevelAssignment reports a statement of the script's own blocks
// (not one nested in a script block, a subexpression or a string) that
// assigns a variable or a member.
func powerShellTopLevelAssignment(root *pwshparse.Node) bool {
	for _, block := range root.Kids {
		if block.Type != "NamedBlockAst" {
			continue
		}
		for _, statement := range block.Kids {
			if statement.Type == "AssignmentStatementAst" && len(statement.Kids) > 0 &&
				(statement.Kids[0].Type == "VariableExpressionAst" || statement.Kids[0].Type == "MemberExpressionAst") {
				return true
			}
		}
	}
	return false
}

// PowerShellGrammarRejects reports a command PowerShell's own parser refuses
// with a parse error. PowerShell runs no statement of a script that does not
// parse, so no PowerShell reading of the command is a reading of what runs.
// A command the port declines (Unsupported) or one past the reading bounds is
// not rejected here.
func PowerShellGrammarRejects(command string) bool {
	if command == "" || len(command) > maxCommandBytes || shellparse.PastReadingBounds(command) {
		return false
	}
	result := pwshparse.ParseTreeOrDecline(command)
	return result != nil && !result.Unsupported && len(result.Errors) != 0
}
