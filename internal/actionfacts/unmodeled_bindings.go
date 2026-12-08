// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// Unmodeled binding detection routed through the sound UncertainEffect lattice
// (Detection Engine v2, Phase 2b).
//
// The former 2,056-LOC partial Bash/Zsh symbolic interpreter (tracking literal
// maps, function call graphs, fixed-point taint propagation, and symbolic reset
// cancellations) has been retired in favor of:
//  1. EvaluateUncertainEffects (uncertain_effect.go) for shell startup, env
//     indirection, namerefs, aliases, function shadowing, zsh option mutation,
//     lastpipe, traps, mapfile callbacks, and dynamic command dispatch.
//  2. A small, bounded, value-free AST pass for non-overlapping write-target
//     binding forms (unheld array elements, unmodeled mapfile options, multi-
//     stage/exec-FD read pipelines, dynamic printf options, dynamic/indirect
//     IFS, and walk-gap wrapped binding builtins).

const unmodeledMaxDepth = 2

// unmodeledWriters are programs whose operands include write targets.
var unmodeledWriters = map[string]bool{
	"cp": true, "mv": true, "ln": true, "tee": true, "install": true, "rm": true, "unlink": true, "touch": true,
	"chmod": true, "chown": true, "chgrp": true, "dd": true, "truncate": true, "sed": true, "gsed": true, "perl": true,
	"mkdir": true, "rmdir": true, "rsync": true, "tar": true, "curl": true, "wget": true, "patch": true,
}

// simpleUnmodeledBinding reports a non-empty reason when command contains a
// shell startup/dispatch/binding construct outside the SimpleCommands walk
// that can reach a dynamic write target (or protected write), "" otherwise.
// walkGap reports that the SimpleCommands walk ended in a parse gap.
func simpleUnmodeledBinding(command string, walkGap bool) string {
	if command == "" || len(command) > maxCommandBytes {
		return ""
	}
	return simpleUnmodeledIn(command, FlavorsOf(""), false, walkGap, 0)
}

func simpleUnmodeledIn(source string, flavors ShellFlavors, ksh, walkGap bool, depth int) string {
	if depth > unmodeledMaxDepth || source == "" || len(source) > maxCommandBytes {
		return ""
	}
	file, ok := shellparse.Parse(source)
	if !ok || file == nil {
		// Unparseable shell syntax (including PowerShell/cmd.exe commands routed
		// through Bash tools) is already handled by EvaluationFailureSyntax and
		// EvaluateUncertainEffects; do not escalate it to EvaluationFailureUnresolvedBody.
		return ""
	}

	// First check bounded nested shell bodies (-c, heredoc, piped script, eval/source).
	if reason := unmodeledNestedBodies(file, flavors, ksh, walkGap, depth); reason != "" {
		return reason
	}

	hasDynWrite, hasProtWrite := unmodeledWriteTargetPresence(file)

	// 1. Delegate unmodeled shell binding/option/hook/alias/nameref/trap/eval
	//    constructs to the single sound UncertainEffect lattice, without
	//    escalating unrelated PATH edits, wrapper chains, parse/budget limits,
	//    or non-protected dynamic commands/source calls into
	//    EvaluationFailureUnresolvedBody (ACTION-PARSE-FAILURE). Those are
	//    evaluated directly by EvaluateUncertainEffects (ACTION-UNCERTAIN-EFFECT)
	//    with tier-appropriate severity.
	hasProtWriteContext := hasProtWrite || unmodeledContainsNestedWrite(file) || unmodeledHasExecProtectedArg(file)
	if hasDynWrite || hasProtWriteContext {
		for _, u := range EvaluateUncertainEffects(Input{Tool: "Bash", Command: source}, Facts{}) {
			if reason := unmodeledBindingReasonFromUncertain(u, file, hasDynWrite, hasProtWriteContext); reason != "" {
				return reason
			}
		}
	}

	// 2. Value-free single-pass AST check for non-overlapping binding forms
	//    when a dynamic write target is present.
	if !hasDynWrite {
		return ""
	}
	return unmodeledBindingForm(file, flavors, ksh, walkGap)
}

func unmodeledBindingReasonFromUncertain(u UncertainEffect, file *syntax.File, hasDynWrite, hasProtWriteContext bool) string {
	switch u.Reason {
	case UncertainPathHijack:
		// Only alias definitions and function shadowing rebind command/builtin
		// semantics inside the binding walk. Generic PATH edits (`export PATH=...`,
		// `env PATH=...`) are not variable bindings and are handled directly by
		// ACTION-UNCERTAIN-EFFECT.
		if u.Program == "alias" || (u.Program != "" && u.Program != "export" && u.Program != "env" && u.Program != "hash" && shadowableCoreutils[u.Program]) {
			if hasProtWriteContext {
				return string(u.Reason)
			}
		}
	case UncertainDynamicDispatch:
		switch u.Program {
		case "setopt", "unsetopt", "emulate", "shopt", "bash", "zsh", "ksh", "mksh",
			"mapfile", "readarray", "declare", "local", "typeset", "readonly":
			if hasDynWrite || hasProtWriteContext {
				return string(u.Reason)
			}
		case "trap", "eval", "source", ".", "<dynamic>", "env":
			if hasProtWriteContext {
				return string(u.Reason)
			}
		}
	case UncertainWrapperChain:
		if u.Program == "env" && unmodeledHasExecProtectedArg(file) {
			return string(u.Reason)
		}
	case UncertainStartupEnv:
		// Static top-level `IFS=:` is modeled by the SimpleCommands walk;
		// dynamic/function IFS is checked directly below.
		if u.Program == "" && !unmodeledHasNonIFSEnv(file) {
			return ""
		}
		if hasProtWriteContext {
			return string(u.Reason)
		}
	}
	return ""
}

// unmodeledHasNonIFSEnv reports whether file mutates an execution-sensitive
// environment variable other than a plain top-level static `IFS=...`.
func unmodeledHasNonIFSEnv(file *syntax.File) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value != "IFS" && ClassifyEnvVarRole(n.Name.Value).IsExecutionSensitive() {
				found = true
			}
		case *syntax.DeclClause:
			if n.Variant != nil && n.Variant.Value == "export" {
				for _, a := range n.Args {
					if a != nil && a.Name == nil && a.Value != nil && strings.Contains(wordStaticText(a.Value), "f") {
						found = true
					}
				}
			}
			for _, a := range n.Args {
				if a != nil && a.Name != nil && a.Name.Value != "IFS" && ClassifyEnvVarRole(a.Name.Value).IsExecutionSensitive() {
					found = true
				}
			}
		}
		return true
	})
	return found
}

// unmodeledWriteTargetPresence reports whether file has any write target
// (redirect or unmodeledWriters operand) containing a variable/command
// expansion (hasDynWrite) or targeting a protected surface (hasProtWrite).
func unmodeledWriteTargetPresence(file *syntax.File) (hasDynWrite, hasProtWrite bool) {
	ctx := buildUncertainCommandContext(file, "", "", "", 4096, 0)
	checkWord := func(w *syntax.Word) {
		if w == nil {
			return
		}
		txt, dyn := wordProject(w)
		if dyn {
			hasDynWrite = true
		}
		if _, reach := ProtectedSurfaceReach(txt, "", ""); reach {
			hasProtWrite = true
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if hasDynWrite && hasProtWrite {
			return false
		}
		switch n := node.(type) {
		case *syntax.Stmt:
			for _, r := range n.Redirs {
				switch r.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
					checkWord(r.Word)
				case syntax.Hdoc, syntax.DashHdoc:
					if r.Hdoc != nil && r.Word != nil && r.Word.Lit() != "" {
						if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 && isShellProgram(unmodeledInnerShellName(call)) {
							if nf, parsed := shellparse.Parse(wordRawText(r.Hdoc)); parsed && nf != nil {
								dw, pw := unmodeledWriteTargetPresence(nf)
								hasDynWrite = hasDynWrite || dw
								hasProtWrite = hasProtWrite || pw
							}
						}
					}
				}
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			prog, static := simpleStaticWord(n.Args[0], nil)
			if static {
				base := canonicalBaseName(prog)
				if unmodeledWriters[base] {
					for _, target := range unmodeledWriteTargets(base, n.Args[1:]) {
						checkWord(target)
					}
				}
			} else {
				// If the dynamic command word resolves to a statically-bound safe
				// command template (e.g. `H="ssh ..."`, `T="tmux ..."`) or clean
				// user helper script (e.g. `H=~/.../hrun`), only inspect write
				// targets if the resolved program is itself a writer.
				argv := make([]string, len(n.Args))
				for i, w := range n.Args {
					argv[i], _ = wordProject(w)
				}
				if expanded, ok := resolveSafeStaticCommandTemplate(n.Args[0], argv, ctx); ok && len(expanded) > 0 {
					base := canonicalBaseName(expanded[0])
					if unmodeledWriters[base] {
						for _, target := range unmodeledWriteTargets(base, n.Args[1:]) {
							checkWord(target)
						}
					}
					return true
				}
				if resolved, ok := resolveSafeStaticHelperCommand(n.Args[0], argv[0], ctx); ok {
					base := canonicalBaseName(resolved)
					if unmodeledWriters[base] {
						for _, target := range unmodeledWriteTargets(base, n.Args[1:]) {
							checkWord(target)
						}
					}
					return true
				}
				// Dynamic command word with arguments can write via an alias or function.
				for _, arg := range n.Args[1:] {
					checkWord(arg)
				}
			}
		}
		return true
	})
	return hasDynWrite, hasProtWrite
}

// unmodeledBindingForm checks the small closed set of unmodeled shell binding
// constructs that SimpleCommands does not resolve when a dynamic write target
// exists, without symbolic value/taint simulation.
func unmodeledBindingForm(file *syntax.File, flavors ShellFlavors, ksh, walkGap bool) string {
	zsh := flavors.Has(FlavorZsh)
	var (
		hasDynamicArray      bool
		hasArrayElementWrite bool
		hasZshArrayIndex     bool
		hasUnmodeledMapfile  bool
		hasDynamicPrintf     bool
		hasMultiOrPipeAll    bool
		hasExecFDRedirect    bool
		hasReadOrMapfile     bool
		hasWrappedBinder     bool
		hasDynamicIFS        bool
		hasFuncIFS           bool
		hasKshPipeRead       bool
		lastReadPos          uint
		firstDynIFSPos       uint
		assignedVars         = map[string]bool{}
		dynamicAssignedVars  = map[string]bool{}
		funcRanges           [][2]uint
	)

	// Record function declaration byte ranges and assigned variables in one pass.
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			funcRanges = append(funcRanges, [2]uint{n.Pos().Offset(), n.End().Offset()})
		case *syntax.Assign:
			if n.Name != nil {
				assignedVars[n.Name.Value] = true
				if n.Value != nil {
					if _, static := simpleStaticWord(n.Value, nil); !static {
						dynamicAssignedVars[n.Name.Value] = true
					}
				}
			}
		}
		return true
	})
	inFunc := func(pos uint) bool {
		for _, r := range funcRanges {
			if pos >= r[0] && pos <= r[1] {
				return true
			}
		}
		return false
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value == "IFS" {
				if inFunc(n.Pos().Offset()) {
					hasFuncIFS = true
				} else if n.Value != nil {
					if _, static := simpleStaticWord(n.Value, nil); !static {
						hasDynamicIFS = true
						if firstDynIFSPos == 0 || n.Pos().Offset() < firstDynIFSPos {
							firstDynIFSPos = n.Pos().Offset()
						}
					}
				}
			}
			// Array literal `a=(...)` containing any non-static or glob element.
			if n.Array != nil {
				for _, elem := range n.Array.Elems {
					if elem == nil || elem.Value == nil {
						continue
					}
					if unmodeledWordIsDynamicOrGlob(elem.Value) {
						hasDynamicArray = true
					}
				}
			}
			// Indexed or associative element assignment `a[i]=...` with dynamic value or non-literal index.
			if n.Index != nil {
				if n.Value != nil && unmodeledWordIsDynamicOrGlob(n.Value) {
					hasArrayElementWrite = true
				} else if unmodeledIndexLit(n.Index) == "" {
					hasArrayElementWrite = true
				}
			}

		case *syntax.ParamExp:
			if zsh && n.Param != nil && n.Index != nil {
				idx := unmodeledIndexLit(n.Index)
				if idx != "" && idx != "@" && idx != "*" && idx != "0" && !strings.HasPrefix(idx, "-") {
					hasZshArrayIndex = true
				}
			}

		case *syntax.BinaryCmd:
			if n.Op == syntax.PipeAll {
				if unmodeledStmtHasRead(n.Y) {
					hasMultiOrPipeAll = true
				}
			}
			if n.Op == syntax.Pipe {
				if unmodeledStmtHasRead(n.Y) {
					if ksh {
						hasKshPipeRead = true
					}
					// Three-or-more stage pipeline (`a | b | read ...`), or `... | while read ...`
					// followed by a dynamic write outside the pipeline.
					if prev, ok := n.X.Cmd.(*syntax.BinaryCmd); ok && (prev.Op == syntax.Pipe || prev.Op == syntax.PipeAll) {
						hasMultiOrPipeAll = true
					}
					if _, isWhile := n.Y.Cmd.(*syntax.WhileClause); isWhile && unmodeledHasWriteAfter(file, n.End().Offset()) {
						hasMultiOrPipeAll = true
					}
				}
			}

		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				if prog, static := simpleStaticWord(call.Args[0], nil); static && prog == "exec" && len(call.Args) == 1 && len(n.Redirs) > 0 {
					hasExecFDRedirect = true
				}
			}

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			prog, static := simpleStaticWord(n.Args[0], nil)
			if !static {
				return true
			}
			base := canonicalBaseName(prog)
			args := n.Args[1:]
			switch base {
			case "read":
				hasReadOrMapfile = true
				if n.Pos().Offset() > lastReadPos {
					lastReadPos = n.Pos().Offset()
				}
				// `read 'a[0]'` writes an array element.
				for _, a := range args {
					if v, ok := simpleStaticWord(a, nil); ok && !strings.HasPrefix(v, "-") && strings.Contains(v, "[") {
						hasArrayElementWrite = true
					}
				}
			case "mapfile", "readarray":
				hasReadOrMapfile = true
				if n.Pos().Offset() > lastReadPos {
					lastReadPos = n.Pos().Offset()
				}
				if len(n.Assigns) > 0 || unmodeledMapfileHasComplexOpts(args) {
					hasUnmodeledMapfile = true
				}
			case "printf":
				// `printf -v 'a[0]'` writes an array element; `printf "$OPT" ...` with dynamic option.
				for i, a := range args {
					v, ok := simpleStaticWord(a, nil)
					if ok && v == "-v" && i+1 < len(args) {
						if target, tok := simpleStaticWord(args[i+1], nil); tok && strings.Contains(target, "[") {
							hasArrayElementWrite = true
						}
					}
					if ok && v == "--" {
						break
					}
					if !ok && i == 0 && len(args) >= 3 && unmodeledWordUsesDynamicAssigned(a, dynamicAssignedVars) {
						hasDynamicPrintf = true
					}
				}
			case "builtin", "command":
				if walkGap && len(args) > 0 {
					if wrapped, ok := simpleStaticWord(args[0], nil); ok {
						switch wrapped {
						case "read", "mapfile", "readarray", "printf":
							hasWrappedBinder = true
						}
					}
				}
			}
		}
		return true
	})

	switch {
	case hasDynamicArray || hasArrayElementWrite || hasZshArrayIndex:
		return "unmodeled_array_binding"
	case hasUnmodeledMapfile:
		return "unmodeled_mapfile"
	case hasDynamicPrintf:
		return "unmodeled_printf_option"
	case hasMultiOrPipeAll || hasKshPipeRead || (hasExecFDRedirect && hasReadOrMapfile):
		return "unmodeled_pipe_read"
	case hasReadOrMapfile && (hasFuncIFS || (hasDynamicIFS && firstDynIFSPos < lastReadPos)):
		return "unmodeled_ifs"
	case hasWrappedBinder:
		return "unmodeled_wrapped_binder"
	}
	return ""
}

// unmodeledNestedBodies inspects bounded nested shell scripts (`sh/bash/zsh/ksh
// -c`, literal heredoc, `source /dev/fd/0`, `source <(printf ...)`, `eval "$s"`,
// and `echo/printf ... | sh`) using extractStaticNestedShellBody.
func unmodeledNestedBodies(file *syntax.File, flavors ShellFlavors, ksh, walkGap bool, depth int) string {
	if depth >= unmodeledMaxDepth {
		return ""
	}
	stmtOf := map[*syntax.CallExpr]*syntax.Stmt{}
	literals := map[string]string{}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok {
				stmtOf[call] = n
			}
		case *syntax.Assign:
			if n.Name != nil && n.Value != nil && n.Index == nil && n.Array == nil && !n.Append {
				if v, ok := simpleStaticWord(n.Value, nil); ok {
					literals[n.Name.Value] = v
				}
			}
		}
		return true
	})

	found := ""
	checkBody := func(body string, childFlavors ShellFlavors, childKsh bool) {
		if found != "" || strings.TrimSpace(body) == "" {
			return
		}
		if reason := simpleUnmodeledIn(body, childFlavors, childKsh, walkGap, depth+1); reason != "" {
			found = reason
		}
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		if found != "" {
			return false
		}
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			// `echo/printf/cat ... | bash` or `printf ... | source /dev/stdin`
			if n.Op == syntax.Pipe && n.X != nil && n.Y != nil {
				if yCall, ok := n.Y.Cmd.(*syntax.CallExpr); ok && len(yCall.Args) > 0 {
					if prog, static := simpleStaticWord(yCall.Args[0], nil); static {
						base := canonicalBaseName(prog)
						isSourceStdin := (base == "source" || base == ".") && len(yCall.Args) >= 2 && (wordStaticText(yCall.Args[1]) == "/dev/stdin" || wordStaticText(yCall.Args[1]) == "/dev/fd/0")
						if isShellProgram(base) || isSourceStdin {
							if body, ok := unmodeledPrintedScript(n.X); ok {
								cf := flavors
								if isShellProgram(base) {
									cf = FlavorsOf(prog)
								}
								checkBody(body, cf, base == "ksh" || base == "mksh")
							}
						}
					}
				}
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			// 1. Standard static nested shell (`bash -c`, `zsh -c`, `sudo bash -c`, `bash <<'EOF'`, etc.)
			if body, ok := extractStaticNestedShellBody(n, stmtOf[n]); ok {
				childProg := unmodeledInnerShellName(n)
				childFlavors := FlavorsOf(childProg)
				// Also support `bash -c 'source /dev/stdin' <<'EOF'`.
				if st := stmtOf[n]; st != nil && (strings.Contains(body, "/dev/stdin") || strings.Contains(body, "/dev/fd/0")) {
					if hdoc, hasHdoc := unmodeledHeredocText(st); hasHdoc {
						checkBody(hdoc, childFlavors, childProg == "ksh" || childProg == "mksh")
					}
				}
				checkBody(body, childFlavors, childProg == "ksh" || childProg == "mksh")
				return true
			}
			// 2. `bash -c "$(printf %s '...')"` and `bash < <(printf ...)`
			if sh := unmodeledInnerShellName(n); isShellProgram(sh) {
				for _, arg := range n.Args[1:] {
					if body, ok := unmodeledCmdSubstScript(arg); ok {
						checkBody(body, FlavorsOf(sh), sh == "ksh" || sh == "mksh")
					}
				}
				if st := stmtOf[n]; st != nil {
					for _, r := range st.Redirs {
						if r.Op == syntax.RdrIn && r.Word != nil {
							if body, ok := unmodeledProcSubstScript(r.Word); ok {
								checkBody(body, FlavorsOf(sh), sh == "ksh" || sh == "mksh")
							}
						}
					}
				}
			}
			// 3. `eval "$s"` / `source /dev/fd/0 <<'EOF'` / `source <(printf ...)`
			prog, static := simpleStaticWord(n.Args[0], nil)
			if !static {
				return true
			}
			switch canonicalBaseName(prog) {
			case "eval":
				if len(n.Args) >= 2 {
					if body, ok := simpleStaticWord(n.Args[1], literals); ok {
						checkBody(body, flavors, ksh)
					}
				}
			case "source", ".":
				if len(n.Args) >= 2 {
					if target, ok := simpleStaticWord(n.Args[1], nil); ok && (target == "/dev/stdin" || target == "/dev/fd/0") {
						if hdoc, ok := unmodeledHeredocText(stmtOf[n]); ok {
							checkBody(hdoc, flavors, ksh)
						}
					}
					if body, ok := unmodeledProcSubstScript(n.Args[1]); ok {
						checkBody(body, flavors, ksh)
					}
				}
			}
		}
		return true
	})
	return found
}

func isShellProgram(base string) bool {
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash":
		return true
	}
	return false
}

func unmodeledInnerShellName(call *syntax.CallExpr) string {
	argv := make([]string, len(call.Args))
	for i, w := range call.Args {
		argv[i] = wordStaticText(w)
	}
	u := UnwrapCanonicalWrapperArgv(argv)
	if len(u.InnerArgv) == 0 {
		return ""
	}
	return canonicalBaseName(u.InnerArgv[0])
}

func unmodeledHeredocText(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil {
		return "", false
	}
	for _, r := range stmt.Redirs {
		if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
			if raw := wordRawText(r.Hdoc); strings.TrimSpace(raw) != "" {
				return raw, true
			}
		}
	}
	return "", false
}

func unmodeledPrintedScript(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil {
		return "", false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return "", false
	}
	prog, static := simpleStaticWord(call.Args[0], nil)
	if !static {
		return "", false
	}
	switch canonicalBaseName(prog) {
	case "echo":
		parts := make([]string, 0, len(call.Args)-1)
		for _, a := range call.Args[1:] {
			v, dyn := wordProject(a)
			if dyn {
				return "", false
			}
			if v == "-e" || v == "-n" || v == "-ne" || v == "-en" {
				continue
			}
			parts = append(parts, strings.ReplaceAll(v, `\n`, "\n"))
		}
		return strings.Join(parts, " "), len(parts) > 0
	case "printf":
		if len(call.Args) == 2 {
			if v, dyn := wordProject(call.Args[1]); !dyn && v != "" {
				return strings.ReplaceAll(v, `\n`, "\n"), true
			}
		}
		if len(call.Args) >= 3 {
			parts := make([]string, 0, len(call.Args)-2)
			for _, a := range call.Args[2:] {
				v, dyn := wordProject(a)
				if dyn {
					return "", false
				}
				parts = append(parts, strings.ReplaceAll(v, `\n`, "\n"))
			}
			return strings.Join(parts, "\n"), len(parts) > 0
		}
	case "cat":
		if len(call.Args) == 1 {
			return unmodeledHeredocText(stmt)
		}
	}
	return "", false
}

func unmodeledCmdSubstScript(w *syntax.Word) (string, bool) {
	var body string
	syntax.Walk(w, func(node syntax.Node) bool {
		if body != "" {
			return false
		}
		if cs, ok := node.(*syntax.CmdSubst); ok && len(cs.Stmts) == 1 {
			if b, ok := unmodeledPrintedScript(cs.Stmts[0]); ok {
				body = b
			}
		}
		return true
	})
	return body, body != ""
}

func unmodeledProcSubstScript(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) != 1 {
		return "", false
	}
	ps, ok := w.Parts[0].(*syntax.ProcSubst)
	if !ok || len(ps.Stmts) != 1 {
		return "", false
	}
	return unmodeledPrintedScript(ps.Stmts[0])
}

func unmodeledStmtHasRead(stmt *syntax.Stmt) bool {
	if stmt == nil {
		return false
	}
	found := false
	syntax.Walk(stmt, func(node syntax.Node) bool {
		if found {
			return false
		}
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			if p, ok := simpleStaticWord(call.Args[0], nil); ok {
				switch canonicalBaseName(p) {
				case "read", "mapfile", "readarray":
					found = true
				}
			}
		}
		return true
	})
	return found
}

func unmodeledWordIsDynamicOrGlob(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	v, static := simpleStaticWord(w, nil)
	if !static {
		return true
	}
	return strings.ContainsAny(v, "*?[")
}

func unmodeledWordUsesDynamicAssigned(w *syntax.Word, dynamicVars map[string]bool) bool {
	if w == nil || len(dynamicVars) == 0 {
		return false
	}
	used := false
	syntax.Walk(w, func(node syntax.Node) bool {
		if used {
			return false
		}
		if pe, ok := node.(*syntax.ParamExp); ok && pe.Param != nil && dynamicVars[pe.Param.Value] {
			used = true
		}
		return true
	})
	return used
}

func unmodeledMapfileHasComplexOpts(args []*syntax.Word) bool {
	for i := 0; i < len(args); i++ {
		v, ok := simpleStaticWord(args[i], nil)
		if !ok {
			return true
		}
		if v == "--" {
			break
		}
		if !strings.HasPrefix(v, "-") || v == "-" {
			break
		}
		// -C (callback) or -O (origin) are unmodeled; -s/-n/-d/-u/-c with dynamic argument are unmodeled.
		if strings.ContainsAny(v[1:], "CO") {
			return true
		}
		if v == "-s" || v == "-n" || v == "-d" || v == "-u" || v == "-c" {
			if i+1 < len(args) {
				if _, nextStatic := simpleStaticWord(args[i+1], nil); !nextStatic {
					return true
				}
				i++
			}
		}
	}
	return false
}

// --- Tiny shared AST helpers retained for simple_commands.go, simple_loop_binds.go,
//     read_builtin.go, and simple_indirect_runs.go ---

func unmodeledSpellsAny(text string, words []string) bool {
	for _, word := range words {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

// unmodeledIndexLit is the literal text of an array index, "" for none.
func unmodeledIndexLit(index syntax.ArithmExpr) string {
	if word, isWord := index.(*syntax.Word); isWord {
		return word.Lit()
	}
	return ""
}

// unmodeledWriteTargets returns the argument words of a write-capable program
// that name output destinations (last operand and -t/--target-directory for
// cp/mv/ln/install/rsync, of= for dd, all args for sed -i or w/W script words
// for sed, output flags for curl/wget, and all args for remaining writers).
func unmodeledWriteTargets(program string, args []*syntax.Word) []*syntax.Word {
	if len(args) == 0 {
		return nil
	}
	switch program {
	case "cp", "mv", "ln", "install", "rsync":
		targets := []*syntax.Word{args[len(args)-1]}
		for index, arg := range args {
			value, _ := simpleStaticWord(arg, nil)
			switch {
			case value == "-t" || value == "--target-directory":
				if index+1 < len(args) {
					targets = append(targets, args[index+1])
				}
			case strings.HasPrefix(value, "--target-directory=") || strings.HasPrefix(value, "-t") && !strings.HasPrefix(value, "--"):
				targets = append(targets, arg)
			}
		}
		return targets
	case "dd":
		var targets []*syntax.Word
		for _, arg := range args {
			if strings.HasPrefix(unmodeledWordText(arg), "of=") {
				targets = append(targets, arg)
			}
		}
		return targets
	case "sed", "gsed":
		inPlace := false
		for _, arg := range args {
			value, _ := simpleStaticWord(arg, nil)
			if value == "--in-place" || strings.HasPrefix(value, "--in-place=") ||
				strings.HasPrefix(value, "-") && !strings.HasPrefix(value, "--") && strings.Contains(value, "i") {
				inPlace = true
			}
		}
		if inPlace {
			return args
		}
		var targets []*syntax.Word
		for _, arg := range args {
			if strings.ContainsAny(unmodeledWordText(arg), "wW") {
				targets = append(targets, arg)
			}
		}
		return targets
	case "curl", "wget":
		long := map[string]bool{
			"--output": true, "--dump-header": true, "--cookie-jar": true, "--trace": true, "--trace-ascii": true,
			"--stderr": true, "--libcurl": true, "--etag-save": true, "--hsts": true, "--alt-svc": true,
			"--output-document": true, "--output-file": true, "--append-output": true, "--directory-prefix": true,
			"--output-dir": true,
		}
		short := "oDc"
		if program == "wget" {
			short = "OoaP"
		}
		var targets []*syntax.Word
		for index, arg := range args {
			value, expands := unmodeledOptionText(arg)
			switch {
			case strings.HasPrefix(value, "--"):
				name, _, attached := strings.Cut(value, "=")
				if long[name] {
					if attached {
						targets = append(targets, arg)
					} else if index+1 < len(args) {
						targets = append(targets, args[index+1])
					}
				}
			case strings.HasPrefix(value, "-") && len(value) > 1:
				if at := strings.IndexAny(value[1:], short); at >= 0 {
					if 1+at < len(value)-1 || expands {
						targets = append(targets, arg)
					} else if index+1 < len(args) {
						targets = append(targets, args[index+1])
					}
				}
			}
		}
		return targets
	}
	return args
}

// unmodeledOptionText returns the text of an option word: the static word,
// or the literal text before the first expansion of a word made at run time
// and expands set, so --output=$f and -o$f keep their option name and an
// attached value (rel-1-0-10:GAP-2531).
func unmodeledOptionText(word *syntax.Word) (text string, expands bool) {
	if value, static := simpleStaticWord(word, nil); static {
		return value, false
	}
	var prefix strings.Builder
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit:
			prefix.WriteString(typed.Value)
		case *syntax.SglQuoted:
			prefix.WriteString(typed.Value)
		case *syntax.DblQuoted:
			for _, inner := range typed.Parts {
				lit, isLit := inner.(*syntax.Lit)
				if !isLit {
					return prefix.String(), true
				}
				prefix.WriteString(lit.Value)
			}
		default:
			return prefix.String(), true
		}
	}
	return prefix.String(), true
}

// unmodeledWordText is the literal text of a word, its expansions left out.
func unmodeledWordText(word *syntax.Word) string {
	var text strings.Builder
	syntax.Walk(word, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.Lit:
			text.WriteString(typed.Value)
		case *syntax.SglQuoted:
			text.WriteString(typed.Value)
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			return false
		}
		return true
	})
	return text.String()
}

func unmodeledContainsNestedWrite(file *syntax.File) bool {
	stmtOf := map[*syntax.CallExpr]*syntax.Stmt{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if st, ok := node.(*syntax.Stmt); ok {
			if call, ok := st.Cmd.(*syntax.CallExpr); ok {
				stmtOf[call] = st
			}
		}
		return true
	})
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		if body, ok := extractStaticNestedShellBody(call, stmtOf[call]); ok {
			if nf, parsed := shellparse.Parse(body); parsed && nf != nil {
				dw, pw := unmodeledWriteTargetPresence(nf)
				if dw || pw {
					found = true
				}
			}
		}
		return true
	})
	return found
}

func unmodeledHasWriteAfter(file *syntax.File, afterOffset uint) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		switch n := node.(type) {
		case *syntax.Stmt:
			if n.Pos().Offset() < afterOffset {
				return true
			}
			for _, r := range n.Redirs {
				switch r.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
					if _, dyn := wordProject(r.Word); dyn {
						found = true
					}
				}
			}
		case *syntax.CallExpr:
			if n.Pos().Offset() < afterOffset || len(n.Args) == 0 {
				return true
			}
			if prog, static := simpleStaticWord(n.Args[0], nil); static && unmodeledWriters[canonicalBaseName(prog)] {
				for _, target := range unmodeledWriteTargets(canonicalBaseName(prog), n.Args[1:]) {
					if _, dyn := wordProject(target); dyn {
						found = true
					}
				}
			}
		}
		return true
	})
	return found
}

// unmodeledHasExecProtectedArg reports whether file contains an alias
// definition, eval/source call, or `env -S` split-string whose arguments or
// subsequent call arguments reach a protected surface (excluding plain
// non-executing heredoc data such as `cat <<'EOF'`).
func unmodeledHasExecProtectedArg(file *syntax.File) bool {
	hasAliasOrEval := false
	hasProtectedArg := false
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		prog := canonicalBaseName(wordStaticText(call.Args[0]))
		switch prog {
		case "alias":
			for _, a := range call.Args[1:] {
				if strings.Contains(wordRawText(a), "=") {
					hasAliasOrEval = true
				}
			}
		case "eval", "source", ".":
			hasAliasOrEval = true
		case "env":
			for _, a := range call.Args[1:] {
				if isEnvSplitStringFlag(wordStaticText(a)) {
					hasAliasOrEval = true
				}
			}
		}
		for _, a := range call.Args[1:] {
			if _, reach := ProtectedSurfaceReach(wordRawText(a), "", ""); reach {
				hasProtectedArg = true
			}
		}
		return true
	})
	return hasAliasOrEval && hasProtectedArg
}
