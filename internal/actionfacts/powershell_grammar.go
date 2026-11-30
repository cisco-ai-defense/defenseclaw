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
// with no error, the script is straight-line (every top-level statement a
// pipeline or an assignment), and either
//   - the POSIX shell grammar refuses it, so a POSIX shell cannot run it at
//     all (a member call, a type literal, a parenthesised cradle), or
//   - a statement is a PowerShell assignment to a variable or a property
//     ($x = 1, $r = Get-Process, [Net.ServicePointManager]::P = v), which a
//     POSIX shell reads only as running a program named by an expansion or by
//     that text.
//
// The Windows dialect choice asked only our model, which leaves such a call
// partial, so it was placed in no dialect and read as POSIX text: a
// download-and-run that does not parse as POSIX got no PowerShell rule on the
// hooks whose shell tool does not name its shell (rel-1-0-10:GAP-2411,
// GAP-2422), and an ordinary assignment read as a computed program made a later
// discard redirect an unknown write (GAP-2394). A script with a top-level if,
// loop, switch, try or function keeps the reading of a call placed in no
// dialect, which reads a branch that never runs (if ($false) { ... }) as not
// run, where our model reads it as run.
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
	straight, assigns := powerShellStraightLine(result.Root)
	if !straight {
		return false
	}
	if _, parsed := shellparse.Parse(command); !parsed {
		return true
	}
	return assigns
}

// powerShellStraightLine reports a script whose own blocks hold only
// pipelines and assignments, and whether one of them assigns a variable or a
// member. A statement nested in a script block, a subexpression or a string is
// not a statement of the script itself.
func powerShellStraightLine(root *pwshparse.Node) (straight, assigns bool) {
	for _, block := range root.Kids {
		if block.Type != "NamedBlockAst" {
			return false, false
		}
		for _, statement := range block.Kids {
			switch statement.Type {
			case "PipelineAst":
			case "AssignmentStatementAst":
				if len(statement.Kids) > 0 &&
					(statement.Kids[0].Type == "VariableExpressionAst" || statement.Kids[0].Type == "MemberExpressionAst") {
					assigns = true
				}
			default:
				return false, false
			}
		}
	}
	return true, assigns
}
