// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/pwshparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// PowerShellGrammarOnly reports a command that is PowerShell code by its
// grammar, whatever our simplified dialect heuristics see. PowerShell's own
// parser (internal/pwshparse) reads it with no error, the script is
// straight-line (every top-level statement a pipeline or an assignment), it is
// not a bare cmd /c|/k|/d launcher, and either:
//   - the POSIX shell grammar refuses it, so a POSIX shell cannot run it at
//     all (a member call, a type literal, a parenthesised cradle such as
//     iex(New-Object Net.WebClient).DownloadString(...)), or
//   - a statement is a PowerShell assignment to a variable or a property
//     ($x = 1, $r = Get-Process, [Net.ServicePointManager]::P = v), which a
//     POSIX shell reads only as running a program named by an expansion or by
//     that text.
//
// A script with a top-level if, loop, switch, try or function keeps the
// unhinted reading so dead branches (if ($false) { ... }) keep their parity
// semantics. Calls past parser bounds are not decided here (rel-1-0-10:GAP-2411,
// GAP-2394).
func PowerShellGrammarOnly(command string) bool {
	if command == "" || len(command) > shellparse.MaxCommandBytes || shellparse.PastReadingBounds(command) {
		return false
	}
	if isCMDLauncherPrefix(command) {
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

func isCMDLauncherPrefix(command string) bool {
	fields := strings.Fields(strings.TrimSpace(command))
	if len(fields) < 2 {
		return false
	}
	prog := strings.ToLower(fields[0])
	if idx := strings.LastIndexAny(prog, `/\`); idx >= 0 {
		prog = prog[idx+1:]
	}
	if prog != "cmd" && prog != "cmd.exe" {
		return false
	}
	for _, flag := range fields[1:] {
		lower := strings.ToLower(flag)
		switch lower {
		case "/c", "/k", "/r", "//c", "//k", "//r":
			return true
		}
		if psparse.CmdStartupSwitch(lower) {
			continue
		}
		return false
	}
	return false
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
