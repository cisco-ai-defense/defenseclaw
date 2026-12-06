// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"mvdan.cc/sh/v3/syntax"
)

var safeNodeStaticConsoleLog = lazyregexp.New(`^console\.log\((?:"[^"\\]*"|'[^'\\]*')\)$`)

func actionDataProofDialect(command string, dialect actionfacts.Dialect, posixShell bool, home string) bool {
	if dialect != actionfacts.DialectPOSIX && dialect != actionfacts.DialectPowerShell &&
		!(dialect == "" && posixShell) {
		return false
	}
	// A Windows home has two shell readings; they must agree on the one
	// statement and its data words before either can discharge a target.
	return !actionWindowsHome(home) || actionPowerShellSimpleCommand(command) != nil
}

func actionPowerShellSimpleCommand(command string) *psparse.Command {
	script, _, err := psparse.ParseEffects(command, psparse.Options{Dialect: psparse.DialectUnknown})
	if err != nil || script == nil || len(script.Diagnostics) != 0 || len(script.Statements) != 1 {
		return nil
	}
	var cmd *psparse.Command
	switch statement := script.Statements[0].(type) {
	case *psparse.Command:
		cmd = statement
	case *psparse.Pipeline:
		if statement.ChainRHS != nil || statement.Background || len(statement.Redirs) != 0 || len(statement.Elements) != 1 {
			return nil
		}
		cmd, _ = statement.Elements[0].(*psparse.Command)
	}
	if cmd == nil || cmd.InvokeOp != "" || cmd.StopParsing != "" {
		return nil
	}
	return cmd
}

// actionStandaloneInterpreterOrdinaryWrite proves a single inline Node call
// whose complete, static writer paths are ordinary. The code word is data to
// the outer shell; a protected path in the writer's content or console text
// is not a destination. Any other command or executable code source keeps
// the ordinary target scans.
func actionStandaloneInterpreterOrdinaryWrite(command, cwd, home string, dialect actionfacts.Dialect, posixShell bool, startup ShellStartup) bool {
	if !actionDataProofDialect(command, dialect, posixShell, home) || startup.File || startup.Other || len(startup.Functions) != 0 {
		return false
	}
	file, parsed := parseShell(command)
	if !parsed || len(file.Stmts) != 1 {
		return false
	}
	stmt := file.Stmts[0]
	if len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess || stmt.Negated {
		return false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 3 || len(call.Assigns) != 0 {
		return false
	}
	program, known := staticProgramWord(call.Args[0], home)
	if !known || programBase(program) != "node" && programBase(program) != "nodejs" {
		return false
	}
	option, known := StaticWord(call.Args[1], home)
	if !known || option != "-e" && option != "--eval" {
		return false
	}
	code, known := StaticWord(call.Args[2], home)
	if !known || strings.ContainsAny(code, "\\`") {
		return false
	}
	// This is a positive code grammar: one built-in fs write with two
	// literals, optionally followed by one literal console.log. Arbitrary
	// Node APIs, aliases, computed members, modules and child execution
	// never enter a negative proof.
	parts := strings.Split(code, ";")
	if len(parts) < 1 || len(parts) > 2 || !safeNodeWriteData.MatchString(strings.TrimSpace(parts[0])) ||
		len(parts) == 2 && !safeNodeStaticConsoleLog.MatchString(strings.TrimSpace(parts[1])) {
		return false
	}
	if actionWindowsHome(home) || dialect == actionfacts.DialectPowerShell {
		ps := actionPowerShellSimpleCommand(command)
		if ps == nil || len(ps.Redirs) != 0 || len(ps.Elements) != 2 {
			return false
		}
		name, nameOK := psparse.LiteralString(ps.Name)
		optionOK := false
		switch option := ps.Elements[0].(type) {
		case *psparse.Parameter:
			optionOK = strings.EqualFold(option.Name, "e") && !option.HasColon
		default:
			value, ok := powerShellCopyArg(ps.Elements[0])
			optionOK = ok && (value == "-e" || value == "--eval")
		}
		psCode, codeOK := powerShellCopyArg(ps.Elements[1])
		if !nameOK || !strings.EqualFold(name, programBase(program)) || !optionOK || !codeOK || psCode != code {
			return false
		}
	}
	class, _ := unprovenInterpreterCode(code, "node", cwd, home, true)
	if class != "" {
		return false
	}
	writes := literalInterpreterWrites(code, "node", cwd, home)
	if len(writes) != 1 {
		return false
	}
	protected := newProtectedFiles(home)
	ssh := filepath.Join(home, ".ssh")
	for _, path := range writes {
		if protectedReachPath(OperandPath(path, cwd), protected, ssh) ||
			actionWindowsHome(home) && actionWindowsWordMentionsTarget(path, cwd, home, false, NewTargetMemo()) {
			return false
		}
	}
	return true
}

// actionStaticDisplayOrdinaryRedirect proves that a display command's text
// is data and its sole output redirect names an ordinary file. Every word
// must be literal: a substitution in the display text may run a writer.
func actionStaticDisplayOrdinaryRedirect(command, cwd, home string, dialect actionfacts.Dialect, posixShell bool, startup ShellStartup) bool {
	if !actionDataProofDialect(command, dialect, posixShell, home) || startup.File || startup.Other || len(startup.Functions) != 0 {
		return false
	}
	file, parsed := parseShell(command)
	if !parsed || len(file.Stmts) != 1 {
		return false
	}
	stmt := file.Stmts[0]
	if len(stmt.Redirs) != 1 || stmt.Background || stmt.Coprocess || stmt.Negated {
		return false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) < 2 {
		return false
	}
	program, known := staticProgramWord(call.Args[0], home)
	if !known || programBase(program) != "echo" && programBase(program) != "printf" &&
		programBase(program) != "write-output" {
		return false
	}
	for _, arg := range call.Args[1:] {
		if _, known := StaticWord(arg, home); !known {
			return false
		}
	}
	redirect := stmt.Redirs[0]
	switch redirect.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
	default:
		return false
	}
	target, known := StaticWord(redirect.Word, home)
	if !known || target == "" || strings.ContainsAny(target, "*?[]") {
		return false
	}
	if protectedReachPath(OperandPath(target, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
		return false
	}
	if actionWindowsHome(home) || dialect == actionfacts.DialectPowerShell {
		ps := actionPowerShellSimpleCommand(command)
		if ps == nil || len(ps.Redirs) != 1 || len(ps.Elements) != len(call.Args)-1 {
			return false
		}
		name, nameOK := psparse.LiteralString(ps.Name)
		if !nameOK || !strings.EqualFold(name, programBase(program)) {
			return false
		}
		for _, element := range ps.Elements {
			if _, known := powerShellCopyArg(element); !known {
				return false
			}
		}
		psTarget, known := psparse.LiteralString(ps.Redirs[0].Target)
		if !known || psTarget == "" || strings.ContainsAny(psTarget, "*?[]") ||
			protectedReachPath(OperandPath(psTarget, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) ||
			actionWindowsHome(home) && actionWindowsWordMentionsTarget(psTarget, cwd, home, false, NewTargetMemo()) {
			return false
		}
	}
	return true
}
