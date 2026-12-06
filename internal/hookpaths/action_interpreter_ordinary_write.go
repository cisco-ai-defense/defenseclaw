// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// actionStandaloneInterpreterOrdinaryWrite proves a single inline Node call
// whose complete, static writer paths are ordinary. The code word is data to
// the outer shell; a protected path in the writer's content or console text
// is not a destination. Any other command or executable code source keeps
// the ordinary target scans.
func actionStandaloneInterpreterOrdinaryWrite(command, cwd, home string) bool {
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
	if !known || !actionInterpreterCodeWrites(code, "node") ||
		strings.Contains(code, "child_process") || strings.Contains(code, "process.binding") ||
		strings.Contains(code, "eval(") || strings.Contains(code, "Function(") ||
		strings.Contains(code, "import(") || strings.Contains(code, "import ") ||
		strings.Contains(code, "vm.") || strings.Contains(code, ".exec(") ||
		strings.Contains(code, ".spawn(") || strings.Contains(code, ".fork(") {
		return false
	}
	// Importing an arbitrary module can run its initialization before the
	// visible fs writer. Only the built-in fs spelling is complete here.
	requires := strings.Count(code, "require(")
	if requires == 0 || requires != strings.Count(code, `require("fs")`)+strings.Count(code, `require('fs')`) ||
		strings.Contains(code, "require (") {
		return false
	}
	class, _ := unprovenInterpreterCode(code, "node", cwd, home, true)
	if class != "" {
		return false
	}
	writes := literalInterpreterWrites(code, "node", cwd, home)
	if len(writes) == 0 {
		return false
	}
	protected := newProtectedFiles(home)
	ssh := filepath.Join(home, ".ssh")
	for _, path := range writes {
		if protectedReachPath(OperandPath(path, cwd), protected, ssh) {
			return false
		}
	}
	return true
}

// actionStaticDisplayOrdinaryRedirect proves that a display command's text
// is data and its sole output redirect names an ordinary file. Every word
// must be literal: a substitution in the display text may run a writer.
func actionStaticDisplayOrdinaryRedirect(command, cwd, home string) bool {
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
	return !protectedReachPath(OperandPath(target, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh"))
}
