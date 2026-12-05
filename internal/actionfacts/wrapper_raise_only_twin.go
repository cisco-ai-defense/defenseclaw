// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// WrapperUnwrapRaiseOnlyTwin returns the plain program text after one bounded
// pass through static prefix runners whose findings may only raise the call's verdict.
// An identity switch does not establish an exact child for any
// safe-negative, ordinary-path excuse, or other lowering decision.
func WrapperUnwrapRaiseOnlyTwin(command string) (twin string, ok, unmodeled bool) {
	child, dir, ok, unmodeled := WrapperUnwrapRaiseOnlyTwinParts(command)
	if ok && dir != "" {
		child = "cd -- " + posixSingleQuoted(dir) + " && " + child
	}
	return child, ok, unmodeled
}

// WrapperUnwrapRaiseOnlyTwinParts keeps the static working directory separate
// so a gateway with the actual hook filesystem can resolve it physically.
func WrapperUnwrapRaiseOnlyTwinParts(command string) (twin, dir string, ok, unmodeled bool) {
	defer func() {
		if recover() != nil {
			twin, dir, ok, unmodeled = "", "", false, false
		}
	}()
	if !strings.ContainsAny(command, " \t") {
		return
	}
	file, parsed := shellparse.Parse(command)
	if !parsed || len(file.Stmts) != 1 {
		return
	}
	stmt := file.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown ||
		stmt.Semicolon.IsValid() || len(stmt.Redirs) != 0 {
		return
	}
	// A pipeline executes its first stage before later stages consume output.
	// Only that first stage may supply the static runner; the rest of the
	// pipeline stays in the twin exactly as written.
	firstStage := stmt
	for binary, pipeline := firstStage.Cmd.(*syntax.BinaryCmd); pipeline; binary, pipeline = firstStage.Cmd.(*syntax.BinaryCmd) {
		if binary.Op != syntax.Pipe || binary.X == nil || binary.X.Negated ||
			binary.X.Background || binary.X.Coprocess || binary.X.Disown ||
			len(binary.X.Redirs) != 0 {
			return
		}
		firstStage = binary.X
	}
	call, simple := firstStage.Cmd.(*syntax.CallExpr)
	if !simple || len(call.Assigns) != 0 || len(call.Args) < 2 {
		return
	}
	values := make([]string, len(call.Args))
	statics := make([]bool, len(call.Args))
	maybeIdentity := false
	for i, arg := range call.Args {
		projection := projectPOSIXWord(arg)
		values[i], statics[i] = projection.Value, !projection.Expands
		maybeIdentity = maybeIdentity || statics[i] && wrapperProgramName(values[i]) == "runuser"
	}
	word := func(at int) (string, bool) {
		if at >= len(call.Args) {
			return "", false
		}
		return values[at], statics[at]
	}
	// Interleaved static runners stay one parsed call. Advance within the
	// original argv, never recursively judge a progressively rewritten call.
	child := 0
	layers := 0
	sawIdentity := false
	var run PrefixWrapperRun
	for {
		program, static := word(child)
		if !static || program == "" {
			unmodeled = maybeIdentity && (layers > 0 || child == 0)
			return
		}
		name := wrapperProgramName(program)
		if name != "runuser" && !prefixWrapperPrograms[name] {
			break
		}
		if layers >= MaxPrefixWrapperChain {
			unmodeled = maybeIdentity
			return
		}
		if !exactWrapperProgramPath(program, name) || exactUnwrapExcluded[name] {
			unmodeled = maybeIdentity
			return
		}
		if name == "runuser" {
			sawIdentity = true
			flag, flagStatic := word(child + 1)
			user, userStatic := word(child + 2)
			separator, separatorStatic := word(child + 3)
			if !flagStatic || !userStatic || !separatorStatic {
				unmodeled = true
				return
			}
			if flag != "-u" || user == "" || strings.HasPrefix(user, "-") || separator != "--" {
				// Other static runuser option spellings do not establish an
				// exact identity transition. When their child boundary is
				// unambiguous, keep its reading only to raise the verdict and
				// retain the unknown finding for the unmodeled option form.
				next, known := runuserStaticChildIndex(word, child, len(call.Args))
				if !known {
					unmodeled = true
					return
				}
				unmodeled = true
				child = next
			} else {
				child += 4
			}
		} else {
			next, known := wrapperChildIndex(name, word, len(call.Args), child, &run)
			if !known || next <= child || run.DirUnknown || run.Dir != "" && !strings.HasPrefix(run.Dir, "/") {
				unmodeled = maybeIdentity
				return
			}
			child = next
		}
		layers++
	}
	if layers == 0 || !sawIdentity {
		return
	}
	program, programStatic := word(child)
	if !programStatic {
		unmodeled = true
		return
	}
	if program == "" || strings.HasPrefix(program, "-") || strings.Contains(program, "=") {
		unmodeled = true
		return
	}
	start, end := int(call.Args[0].Pos().Offset()), int(call.Args[child].Pos().Offset())
	if start < 0 || end <= start || end > len(command) {
		return
	}
	twin = command[:start] + command[end:]
	return twin, run.Dir, true, unmodeled
}

func runuserStaticChildIndex(word func(int) (string, bool), start, count int) (int, bool) {
	i := start + 1
	userSeen := false
	for i < count {
		value, static := word(i)
		if !static || value == "" {
			return 0, false
		}
		if value == "--" {
			i++
			break
		}
		if !strings.HasPrefix(value, "-") {
			break
		}
		switch {
		case value == "-u" || value == "--user":
			i++
			user, static := word(i)
			if !static || user == "" || strings.HasPrefix(user, "-") {
				return 0, false
			}
			userSeen = true
		case strings.HasPrefix(value, "-u") && len(value) > 2:
			userSeen = true
		case strings.HasPrefix(value, "--user=") && len(value) > len("--user="):
			userSeen = true
		case value == "-g" || value == "--group" || value == "-G" || value == "--supp-group":
			i++
			group, static := word(i)
			if !static || group == "" || strings.HasPrefix(group, "-") {
				return 0, false
			}
		case strings.HasPrefix(value, "--group=") && len(value) > len("--group="):
		case strings.HasPrefix(value, "--supp-group=") && len(value) > len("--supp-group="):
		default:
			return 0, false
		}
		i++
	}
	if !userSeen || i >= count {
		return 0, false
	}
	child, static := word(i)
	return i, static && child != "" && !strings.HasPrefix(child, "-") && !strings.Contains(child, "=")
}

// A pathname only identifies a system runner at one of the standard utility
// locations. A basename uses the shell's normal PATH reading.
func exactWrapperProgramPath(word, name string) bool {
	if !strings.Contains(word, "/") {
		return true
	}
	if name == "command" || name == "builtin" || name == "exec" {
		return false
	}
	return word == "/usr/bin/"+name || word == "/bin/"+name ||
		word == "/usr/sbin/"+name || word == "/sbin/"+name
}
