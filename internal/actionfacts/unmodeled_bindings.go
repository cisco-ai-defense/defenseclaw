// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strconv"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// Bindings the walk does not model. The walk reads read, mapfile, readarray,
// printf -v, a pipe last stage and IFS in the forms it knows; around them are
// forms that change what a name holds in ways it does not follow: zsh
// options, shell options given by flag, environment or a quoted word, a ksh
// last stage, a pipe-all or a longer pipe into a read, a zsh array index,
// mapfile options and element writes, a printf whose option words are known
// only at run time, a builtin or command wrapper, and an IFS the walk cannot
// read. When such a form sits on a binding that a later write target
// expands, the call is marked unmodeled: the unresolved-body reading
// (EvaluationFailureUnresolvedBody), the alert of every pack and never a
// block. A form whose names no write target expands marks nothing.
// (rel-1-0-10:GAP-2458, GAP-2459, GAP-2460, GAP-2472, GAP-2475, GAP-2476,
// GAP-2477, GAP-2478; rel-1-0-6:GAP-0628.)

// unmodeledMaxBodies bounds the shell bodies the detectors read: the call
// and its nested -c bodies (counted).
const unmodeledMaxBodies = 8

// unmodeledPrefilter holds words one of which every detected form spells.
var unmodeledPrefilter = []string{"read", "mapfile", "printf", "setopt", "unsetopt", "emulate", "IFS", "=(", "]=", "]+=", "|&", "eval", "alias", "declare -n", "local -n", "typeset -n"}

// unmodeledWriters are programs whose operands are write targets.
var unmodeledWriters = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"cp": true, "mv": true, "ln": true, "tee": true, "install": true, "rm": true, "unlink": true, "touch": true,
		"chmod": true, "chown": true, "chgrp": true, "dd": true, "truncate": true, "sed": true, "gsed": true, "perl": true,
		"mkdir": true, "rmdir": true, "rsync": true, "tar": true, "curl": true, "wget": true, "patch": true,
	}
})

// unmodeledOptions are the options of the shell a body runs in.
type unmodeledOptions struct {
	// zshOptions: zsh runs with an option that changes word splitting or
	// emulation (zsh -y, -o NAME, --emulate).
	zshOptions bool
	// lastStage: the last pipe stage may run in the shell in a way the walk
	// does not read (bash -O, BASHOPTS, a quoted shopt word, ksh).
	lastStage bool
	// walkGap: the walk of the call ended in a parse gap (T7).
	walkGap bool
	// stdinScript is a literal script supplied to a -c body that sources
	// /dev/stdin. It is carried only through this bounded nested-body walk.
	stdinScript string
	stdinKnown  bool
	// sh and zsh expand aliases by default while reading a later line.
	aliasDefault bool
}

// simpleUnmodeledBinding returns the detector (T1 to T8) that marks the
// shell command as unmodeled, "" for none. walkGap reports a walk that ended
// in a parse gap, the only case a builtin or command wrapper marks (T7): a
// wrapped builtin the walk reads is modeled.
func simpleUnmodeledBinding(command string, walkGap bool) string {
	if command == "" || len(command) > maxCommandBytes || !unmodeledSpellsAny(command, unmodeledPrefilter) {
		return ""
	}
	budget := unmodeledMaxBodies
	return simpleUnmodeledIn(command, FlavorsOf(""), unmodeledOptions{walkGap: walkGap}, &budget)
}

func unmodeledSpellsAny(text string, words []string) bool {
	for _, word := range words {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

func simpleUnmodeledIn(source string, flavors ShellFlavors, options unmodeledOptions, budget *int) string {
	if *budget <= 0 {
		return ""
	}
	*budget--
	file, ok := shellparse.Parse(source)
	if !ok {
		return ""
	}
	zsh := flavors.Has(FlavorZsh)
	aliasDefault := zsh || options.aliasDefault
	found := ""
	mark := func(detector string) {
		if found == "" {
			found = detector
		}
	}
	// stmtOf holds the statement of each command: a write target of the
	// statement itself (its redirects, opened before the command runs) is
	// not one the command binds.
	stmtOf := map[syntax.Command]*syntax.Stmt{}
	// literals are the names the body assigns one literal word, never
	// another value: a word that expands one is read with it.
	literals, ambiguous, assigned := map[string]string{}, map[string]bool{}, map[string]bool{}
	fixedAt := map[string][]int{}
	arrayNames := map[string]bool{}
	insideDynamic := map[int]bool{}
	insideLoop := map[int]bool{}
	// Here-document parameters expand when the owning command starts, even
	// when their source text follows another command on the same line.
	heredocAt := map[int]int{}
	sourceFunction := map[int]string{}
	readFunction := map[int]string{}
	callFunction := map[int]string{}
	type callSite struct {
		name, parent string
		at           int
	}
	var callSites []callSite
	// declared are the functions the body declares: a call of one runs the
	// function, not the builtin of that name.
	declared := map[string]bool{}
	// arrayValues are the elements the body's array assignments give a
	// value the walk does not hold (T9).
	arrayValues := map[string]*unmodeledArrayValues{}
	nameref := map[string]string{}
	var decls []*syntax.DeclClause
	markDynamicOrder := func(root syntax.Node, function string) {
		syntax.Walk(root, func(child syntax.Node) bool {
			switch child.(type) {
			case *syntax.Assign:
				insideDynamic[int(child.Pos().Offset())] = true
				if function == "" {
					insideLoop[int(child.Pos().Offset())] = true
				} else {
					sourceFunction[int(child.Pos().Offset())] = function
				}
			case *syntax.CallExpr:
				insideDynamic[int(child.Pos().Offset())] = true
				if function == "" {
					insideLoop[int(child.Pos().Offset())] = true
				} else {
					sourceFunction[int(child.Pos().Offset())] = function
					callFunction[int(child.Pos().Offset())] = function
				}
			case *syntax.ParamExp:
				if function != "" {
					readFunction[int(child.Pos().Offset())] = function
				}
			}
			return true
		})
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.Redirect:
			if (typed.Op == syntax.Hdoc || typed.Op == syntax.DashHdoc) && typed.Hdoc != nil {
				syntax.Walk(typed.Hdoc, func(child syntax.Node) bool {
					if exp, ok := child.(*syntax.ParamExp); ok {
						heredocAt[int(exp.Pos().Offset())] = int(typed.Pos().Offset())
					}
					return true
				})
			}
		case *syntax.FuncDecl:
			if typed.Name != nil {
				declared[typed.Name.Value] = true
				markDynamicOrder(typed.Body, typed.Name.Value)
			}
		case *syntax.ForClause, *syntax.WhileClause:
			markDynamicOrder(typed, "")
		case *syntax.Stmt:
			if typed.Cmd != nil {
				stmtOf[typed.Cmd] = typed
			}
		case *syntax.Assign:
			if typed.Name == nil {
				return true
			}
			value, known := "", false
			if typed.Value != nil && typed.Index == nil && typed.Array == nil && !typed.Append {
				value, known = simpleStaticWord(typed.Value, nil)
			}
			assigned[typed.Name.Value] = true
			if typed.Array != nil || typed.Index != nil && typed.Value != nil {
				arrayNames[typed.Name.Value] = true
				if arrayValues[typed.Name.Value] == nil {
					arrayValues[typed.Name.Value] = &unmodeledArrayValues{at: map[int]bool{}, zshAt: map[int]bool{}}
				}
				if typed.Array != nil {
					arrayValues[typed.Name.Value].add(typed)
				} else {
					arrayValues[typed.Name.Value].addElement(typed)
				}
			}
			if prior, seen := literals[typed.Name.Value]; !known || seen && prior != value {
				ambiguous[typed.Name.Value] = true
			}
			literals[typed.Name.Value] = value
		case *syntax.CallExpr:
			if len(typed.Args) != 0 {
				if program, static := simpleStaticWord(typed.Args[0], nil); static {
					callSites = append(callSites, callSite{program, callFunction[int(typed.Pos().Offset())], int(typed.Pos().Offset())})
				}
			}
			if read, parsed := ParseReadCall(typed); parsed && read.Array && len(read.Names) != 0 {
				arrayNames[read.Names[0]] = true
			}
			if len(typed.Args) != 0 {
				if program, static := simpleStaticWord(typed.Args[0], nil); static && (program == "mapfile" || program == "readarray") {
					arrayNames[unmodeledMapfileArray(typed.Args[1:])] = true
				}
			}
		case *syntax.DeclClause:
			decls = append(decls, typed)
			// A nameref's target is spelled as text, but reading the name
			// reads that target. Keep only a statically named target.
			if typed.Variant != nil && (typed.Variant.Value == "declare" || typed.Variant.Value == "local" || typed.Variant.Value == "typeset") {
				ref := false
				for _, arg := range typed.Args {
					if arg.Name == nil {
						if arg.Value != nil {
							if option, static := simpleStaticWord(arg.Value, nil); static && strings.Contains(option, "n") && strings.HasPrefix(option, "-") {
								ref = true
							}
						}
						continue
					}
					if ref && arg.Value != nil {
						if target, static := simpleStaticWord(arg.Value, nil); static {
							nameref[arg.Name.Value] = target
						}
					}
				}
			}
		}
		return true
	})
	indirectRuns := simpleIndirectFunctionRuns(file)
	indirectFunctions := indirectRuns.functions
	// Function bodies are declared in text order but run at their call sites.
	// Propagate each top-level call through a bounded chain of static calls so
	// a fixed assignment before the call can cancel a copied name.
	functionCalls := map[string][]int{}
	callSeen := map[string]map[int]bool{}
	addCall := func(name string, at int) bool {
		if callSeen[name] == nil {
			callSeen[name] = map[int]bool{}
		}
		if callSeen[name][at] {
			return false
		}
		callSeen[name][at] = true
		functionCalls[name] = append(functionCalls[name], at)
		return true
	}
	children := map[string][]string{}
	for _, site := range callSites {
		if !declared[site.name] {
			continue
		}
		if site.parent == "" {
			addCall(site.name, site.at)
		} else {
			children[site.parent] = append(children[site.parent], site.name)
		}
	}
	// A recursive call can revisit a body after any later binding in it.
	// Its first literal call is therefore not a sound cancellation point.
	recursiveFunctions := map[string]bool{}
	for root := range declared {
		if len(declared) > 64 {
			recursiveFunctions[root] = true
			continue
		}
		seen := map[string]bool{}
		pending := append([]string(nil), children[root]...)
		for len(pending) != 0 {
			name := pending[0]
			pending = pending[1:]
			if name == root {
				recursiveFunctions[root] = true
				break
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			pending = append(pending, children[name]...)
		}
	}
	// A literal trap handler, eval of a function name, or a command name
	// held in one fixed variable runs the same declared function. Resolve
	// these after collecting assignments so reverse declarations work too.
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		program, static := simpleStaticWord(call.Args[0], nil)
		name := ""
		switch {
		case static && program == "trap" && len(call.Args) >= 3:
			name, _ = simpleStaticWord(call.Args[1], nil)
		case static && program == "eval" && len(call.Args) == 2:
			name, _ = simpleStaticWord(call.Args[1], nil)
		case !static && len(call.Args[0].Parts) == 1:
			if exp, ok := call.Args[0].Parts[0].(*syntax.ParamExp); ok && exp.Param != nil && !ambiguous[exp.Param.Value] {
				name = literals[exp.Param.Value]
			}
		}
		if declared[name] && !indirectFunctions[name] {
			addCall(name, int(call.Pos().Offset()))
		}
		return true
	})
	for range 8 {
		changed := false
		for parent, names := range children {
			for _, name := range names {
				for _, at := range functionCalls[parent] {
					changed = addCall(name, at) || changed
				}
			}
		}
		if !changed {
			break
		}
	}
	for name := range ambiguous {
		delete(literals, name)
	}
	// Only a straight-line, top-level fixed assignment cancels a copied
	// name. One inside a function or conditional might never run.
	for _, stmt := range file.Stmts {
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || stmt.Background || stmt.Coprocess || len(call.Args) != 0 {
			continue
		}
		for _, assign := range call.Assigns {
			if assign.Name != nil && !arrayNames[assign.Name.Value] && !indirectRuns.uncertain && !simpleMayBeReadonlyScript(file, decls, assign.Name.Value) && assign.Index == nil && assign.Array == nil && !assign.Append && assign.Value != nil {
				if _, static := simpleStaticWord(assign.Value, nil); static {
					fixedAt[assign.Name.Value] = append(fixedAt[assign.Name.Value], int(assign.Pos().Offset()))
				}
			}
		}
	}
	reaches := func(names map[string]bool, after syntax.Node, indexed bool) bool {
		end := after.End()
		if command, isCommand := after.(syntax.Command); isCommand && stmtOf[command] != nil {
			end = stmtOf[command].End()
		}
		return unmodeledReachesWrite(file, names, int(end.Offset()), indexed, aliasDefault)
	}
	// readsUnheld matches an expansion that reads an array element the
	// walk holds no value for (unmodeledArrayValues.reads), or a name a
	// plain assignment, printf -v or read here-string binds from one
	// (derived): the walk binds that name from a value it does not have.
	derived := map[string]bool{}
	derivedAt := map[string][]int{}
	derivedDynamic := map[string]bool{}
	readsUnheld := func(exp *syntax.ParamExp) bool {
		name := exp.Param.Value
		if target, ok := nameref[name]; ok {
			base, index, indexed := strings.Cut(target, "[")
			if indexed && strings.HasSuffix(index, "]") && arrayValues[base].held() {
				index = strings.TrimSuffix(index, "]")
				ref := &syntax.ParamExp{Param: &syntax.Lit{Value: base}, Index: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: index}}}}
				if arrayValues[base].reads(ref, flavors) {
					return true
				}
			}
		}
		values := arrayValues[name]
		if values.held() && values.reads(exp, flavors) {
			return true
		}
		if !derived[name] {
			return false
		}
		if function := readFunction[int(exp.Pos().Offset())]; function != "" {
			if indirectFunctions[function] || recursiveFunctions[function] {
				return true
			}
			for _, at := range functionCalls[function] {
				if unmodeledDerivedActive(derivedAt[name], fixedAt[name], at, derivedDynamic[name]) {
					return true
				}
			}
			return false
		}
		at := int(exp.Pos().Offset())
		if commandAt, ok := heredocAt[at]; ok {
			at = commandAt
		}
		return unmodeledDerivedActive(derivedAt[name], fixedAt[name], at, derivedDynamic[name])
	}
	if len(arrayValues) != 0 {
		if !unmodeledDeriveNames(file, stmtOf, readsUnheld, derived, derivedAt, derivedDynamic, insideDynamic, insideLoop, sourceFunction, functionCalls, indirectFunctions, zsh) {
			mark("T9")
		}
	}
	zshOptionsSet := zsh && options.zshOptions
	lastStage := options.lastStage
	// arrays are the arrays the body fills; zshArrays the ones zsh has
	// too (an array assignment: zsh has no mapfile or read -a).
	arrays, zshArrays := map[string]bool{}, map[string]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if found != "" {
			return false
		}
		switch typed := node.(type) {
		case *syntax.Stmt:
			if call, ok := typed.Cmd.(*syntax.CallExpr); ok {
				if shell, args, known := unmodeledStaticShell(call); known && unmodeledShellReadsStdin(shell, args) {
					for _, redir := range typed.Redirs {
						if (redir.Op != syntax.Hdoc && redir.Op != syntax.DashHdoc) || redir.Hdoc == nil || posixHeredocDelimiterQuoted(redir.Word) {
							continue
						}
						writer := false
						unheld := false
						for _, part := range redir.Hdoc.Parts {
							if lit, ok := part.(*syntax.Lit); ok {
								for _, line := range strings.Split(lit.Value, "\n") {
									words := strings.Fields(strings.TrimSpace(line))
									writer = writer || len(words) != 0 && unmodeledWriters()[words[0]]
								}
							}
							syntax.Walk(part, func(child syntax.Node) bool {
								if exp, ok := child.(*syntax.ParamExp); ok && exp.Param != nil && readsUnheld(exp) {
									unheld = true
								}
								return true
							})
						}
						if writer && unheld {
							mark("T9")
						}
					}
				}
			}
		case *syntax.BinaryCmd:
			if typed.Op != syntax.Pipe && typed.Op != syntax.PipeAll {
				return true
			}
			stages := unmodeledStages(typed)
			last := stages[len(stages)-1]
			if sink, ok := last.Cmd.(*syntax.CallExpr); ok && stdinRedirectCount(last) == 0 {
				program, args, shell := unmodeledStaticShell(sink)
				path, sourced := unmodeledStaticSource(sink)
				pathValue, staticPath := "", false
				if sourced {
					pathValue, staticPath = simpleStaticWord(path, nil)
				}
				if shell && unmodeledShellReadsStdin(program, args) || sourced && staticPath && unmodeledStdinPath(pathValue) {
					input := stageText{}
					for _, stage := range stages[:len(stages)-1] {
						input.text, input.known = unmodeledStageOutput(stage, input)
					}
					if input.known {
						flavor := flavors
						if shell {
							flavor = FlavorsOf(program)
						}
						if detector := simpleUnmodeledIn(input.text, flavor, unmodeledOptions{}, budget); detector != "" {
							mark(detector)
						}
					}
				}
			}
			names := unmodeledBinders(last)
			if len(names) == 0 || !reaches(names, typed, false) {
				return true
			}
			_, plain := last.Cmd.(*syntax.CallExpr)
			switch {
			case zsh && (typed.Op == syntax.PipeAll || len(stages) > 2 || !plain):
				// T3: zsh runs the last stage in the shell; the walk reads only
				// a plain two-stage pipe into a call.
				mark("T3")
			case lastStage:
				// T2: a last stage the shell may run in the shell by an option
				// or a ksh the walk does not read.
				mark("T2")
			}
			return false
		case *syntax.Assign:
			if typed.Name != nil && typed.Array != nil {
				arrays[typed.Name.Value] = true
				zshArrays[typed.Name.Value] = true
			}
			if typed.Name != nil && typed.Index != nil && arrays[typed.Name.Value] {
				// T5: an element write the walk follows only for a literal
				// number.
				if word, isWord := typed.Index.(*syntax.Word); !isWord || strings.Trim(word.Lit(), "0123456789") != "" || word.Lit() == "" {
					if reaches(map[string]bool{typed.Name.Value: true}, typed, false) {
						mark("T5")
					}
				}
			}
			if typed.Name != nil && (typed.Array != nil || typed.Index != nil) && arrayValues[typed.Name.Value].held() && unmodeledReachesWriteBy(file, readsUnheld, 0, aliasDefault) {
				// T9: the walk binds no element of an array or element
				// assignment; a write target anywhere in the body (a
				// function declared before the assignment runs after it)
				// reads an element it gives a value the walk does not hold,
				// or a name bound from one, in any shell
				// (rel-1-0-10:GAP-2558).
				mark("T9")
			}
		case *syntax.CallExpr:
			if len(typed.Args) == 0 {
				return true
			}
			program, static := simpleStaticWord(typed.Args[0], nil)
			if !static {
				return true
			}
			program = commandProgram(program)
			args := typed.Args[1:]
			if path, sourced := unmodeledStaticSource(typed); sourced {
				if body, known := unmodeledSourceText(path, stmtOf[typed], options); known {
					if detector := simpleUnmodeledIn(body, flavors, unmodeledOptions{}, budget); detector != "" {
						mark(detector)
					}
				}
			}
			switch program {
			case "setopt", "unsetopt", "emulate":
				if zsh {
					zshOptionsSet = true
				}
			case "shopt", "set":
				for _, arg := range args {
					if value, known := simpleStaticWord(arg, nil); !known || value != arg.Lit() || value == "lastpipe" && program == "set" {
						// A quoted or computed option word: the walk reads
						// lastpipe only as a literal.
						lastStage = true
					}
				}
			case "mapfile", "readarray":
				name := unmodeledMapfileArray(args)
				arrays[name] = true
				if (unmodeledMapfileOptions(args) || len(typed.Assigns) != 0) && reaches(map[string]bool{name: true}, typed, false) {
					// T5: mapfile options whose effect the walk does not read.
					mark("T5")
				}
			case "read":
				if element := unmodeledElementName(args, arrays); element != "" && reaches(map[string]bool{element: true}, typed, false) {
					// T5: a read of an array element the walk does not follow.
					mark("T5")
				}
				if read, parsed := ParseReadCall(typed); parsed {
					names := map[string]bool{}
					for _, name := range read.Names {
						names[name] = true
					}
					if read.Array {
						for name := range names {
							arrays[name] = true
						}
					}
					if !read.OwnIFS && unmodeledIFSUnknown(file, typed) && reaches(names, typed, false) {
						// T8: an IFS the walk cannot read reaches the read.
						mark("T8")
					}
				}
			case "printf":
				if element := unmodeledElementName(args, arrays); element != "" && reaches(map[string]bool{element: true}, typed, false) {
					// T5: printf -v of an array element the walk does not follow.
					mark("T5")
				}
				if unmodeledPrintfDynamic(args, literals, assigned) && reaches(nil, typed, false) {
					// T6: a printf -v whose option or name word is known only
					// at run time.
					mark("T6")
				}
			case "declare", "typeset", "local", "let", "unset", "eval":
				for name := range arrays {
					if unmodeledWritesArray(args, name) && reaches(map[string]bool{name: true}, typed, false) {
						// T5: an element write by a builtin the walk does not
						// follow.
						mark("T5")
					}
				}
				if program == "eval" && len(args) == 1 {
					body, known := simpleStaticScriptWord(args[0], literals)
					if !known {
						body, known = unmodeledSubstitutionText(args[0])
					}
					if known {
						if detector := simpleUnmodeledIn(body, flavors, unmodeledOptions{}, budget); detector != "" {
							mark(detector)
						}
					}
				}
			case "builtin", "command":
				if options.walkGap && !declared[program] && len(args) != 0 {
					if wrapped, known := simpleStaticWord(args[0], nil); known && (wrapped == "read" || wrapped == "mapfile" || wrapped == "readarray" || wrapped == "printf") &&
						reaches(nil, typed, false) {
						// T7: a wrapped binding builtin ends the walk.
						mark("T7")
					}
				}
			}
			if shell, shellArgs, ok := unmodeledStaticShell(typed); ok {
				unmodeledNestedShell(shell, shellArgs, typed, stmtOf[typed], literals, budget, mark)
			}
			if zshOptionsSet && zsh && found == "" {
				// T1: a zsh option changes how the words of a binding split.
				if names := unmodeledBinders(&syntax.Stmt{Cmd: typed}); len(names) != 0 && reaches(names, typed, false) {
					mark("T1")
				}
			}
		case *syntax.DeclClause:
			for _, assign := range typed.Args {
				name := ""
				switch {
				case assign.Name != nil:
					name = assign.Name.Value
				case assign.Value != nil:
					if value, known := simpleStaticWord(assign.Value, nil); !known {
						name = "*"
					} else {
						name, _, _ = strings.Cut(value, "[")
					}
				}
				for array := range arrays {
					if (name == "*" || name == array) && reaches(map[string]bool{array: true}, typed, false) {
						// T5: a declaration that writes an element of an array
						// (declare a[0]=x, local a, a word known only at run
						// time).
						mark("T5")
					}
				}
			}
		case *syntax.ForClause:
			if zshOptionsSet && zsh {
				if iter, isIter := typed.Loop.(*syntax.WordIter); isIter && iter.Name != nil &&
					unmodeledReachesWrite(file, map[string]bool{iter.Name.Value: true}, int(iter.Pos().Offset()), false, aliasDefault) {
					mark("T1")
				}
			}
		case *syntax.ParamExp:
			if zsh && typed.Param != nil && typed.Index != nil && zshArrays[typed.Param.Value] && unmodeledZshIndexDiffers(typed.Index) {
				// T4: zsh indexes arrays from 1, the walk from 0.
				if unmodeledReachesWrite(file, map[string]bool{typed.Param.Value: true}, 0, true, aliasDefault) {
					mark("T4")
				}
			}
		}
		return true
	})
	return found
}

// unmodeledStaticShell finds a statically named shell behind the wrappers the
// walk unwraps. An opaque operand never supplies the executable or an option;
// a positional argument after -s may be opaque without changing stdin mode.
func unmodeledStaticShell(call *syntax.CallExpr) (string, []*syntax.Word, bool) {
	if call == nil || len(call.Args) == 0 {
		return "", nil, false
	}
	argv := unmodeledProjectedArgv(call.Args)
	index := 0
	var run PrefixWrapperRun
	value := func(at int) (string, bool) {
		if at < 0 || at >= len(argv) || argv[at] == "\x00" {
			return "", false
		}
		return argv[at], true
	}
	for range 8 {
		if index >= len(argv) {
			break
		}
		next, known := wrapperChildIndexOf(commandProgram(argv[index]), value, len(argv), index, &run)
		if !known || next <= index {
			break
		}
		index = next
	}
	child := argv[index:]
	if index == 0 {
		// env -S splits one argument into several program words.
		child = transparentWrapperTarget(argv)
	}
	if len(child) > 1 && commandProgram(child[0]) == "busybox" {
		child = child[1:]
	}
	if len(child) == 0 {
		return "", nil, false
	}
	program := commandProgram(child[0])
	switch program {
	case "bash", "sh", "zsh", "ksh", "mksh", "ksh93", "dash":
		// Keep original AST words when the wrapper only removed a prefix.
		// A split env -S argument has no one-to-one AST word; use its
		// statically projected words instead.
		if len(child) <= len(argv) {
			at := len(argv) - len(child)
			match := true
			for i, value := range child {
				if argv[at+i] != value {
					match = false
					break
				}
			}
			if match {
				return program, call.Args[at:], true
			}
		}
		words := make([]*syntax.Word, len(child))
		// env -S may insert the executable and an option, while the final
		// body still has its original quoting. Preserve suffix AST words.
		for i, j := len(child)-1, len(argv)-1; i >= 0 && j >= 0 && child[i] == argv[j]; i, j = i-1, j-1 {
			words[i] = call.Args[j]
		}
		for i, value := range child {
			if words[i] == nil {
				words[i] = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: value}}}
			}
		}
		return program, words, true
	default:
		return "", nil, false
	}
}

// unmodeledStaticSource recognizes the source and dot builtins through the
// same command/env prefix as the walk. The path remains its original AST word
// so a process substitution can be read without inventing its output.
func unmodeledStaticSource(call *syntax.CallExpr) (*syntax.Word, bool) {
	if call == nil || len(call.Args) < 2 {
		return nil, false
	}
	argv := unmodeledProjectedArgv(call.Args)
	child := POSIXExecWrapperTarget(argv)
	if len(child) != 0 && commandProgram(child[0]) == "builtin" {
		child = child[1:]
	}
	if len(child) < 2 || commandProgram(child[0]) != "source" && commandProgram(child[0]) != "." {
		return nil, false
	}
	index := len(argv) - len(child) + 1
	if index < 0 || index >= len(call.Args) {
		return nil, false
	}
	return call.Args[index], true
}

func unmodeledSourceText(path *syntax.Word, stmt *syntax.Stmt, options unmodeledOptions) (string, bool) {
	if path == nil {
		return "", false
	}
	if body, known := unmodeledProcessSubstText(path); known {
		return body, true
	}
	if value, static := simpleStaticWord(path, nil); static && unmodeledStdinPath(value) {
		if body, known := unmodeledStdinText(stmt); known {
			return body, true
		}
		return options.stdinScript, options.stdinKnown
	}
	return "", false
}

func unmodeledProjectedArgv(words []*syntax.Word) []string {
	argv := make([]string, len(words))
	for i, word := range words {
		value, static := simpleStaticWord(word, nil)
		if !static {
			value = "\x00"
		}
		argv[i] = value
	}
	return argv
}

func unmodeledShellReadsStdin(program string, args []*syntax.Word) bool {
	argv := unmodeledProjectedArgv(args)
	if program == "zsh" {
		// Zsh has unconditional startup input, so the main invocation
		// parser cannot call it authoritative. This marker still follows
		// a literal stdin script after its option grammar.
		forced := false
		for i := 1; i < len(argv); i++ {
			arg := argv[i]
			switch {
			case arg == "--":
				return forced || i+1 == len(argv)
			case strings.HasPrefix(arg, "--"):
				// Zsh spells setopt names as long invocation options. They
				// do not consume the following word; refuse the forms that
				// stop before a stdin script can run.
				if len(arg) == 2 || strings.Contains(arg, "=") || arg == "--help" || arg == "--version" ||
					arg == "--noexec" || arg == "--no-exec" || arg == "--command" {
					return false
				}
				continue
			case arg == "-s":
				forced = true
			case arg == "-o" || arg == "+o":
				i++
				if i >= len(argv) || argv[i] == "\x00" {
					return false
				}
			case strings.HasPrefix(arg, "-o") && len(arg) > 2 || strings.HasPrefix(arg, "+o") && len(arg) > 2:
				continue
			case len(arg) > 1 && (arg[0] == '-' || arg[0] == '+'):
				if strings.ContainsAny(arg[1:], "cn") {
					return false
				}
			default:
				return forced
			}
		}
		return true
	}
	if program == "ksh93" {
		program = "ksh"
	}
	if program == "sh" && len(argv) > 1 && argv[1] == "--login" {
		argv = append([]string{argv[0]}, argv[2:]...)
	}
	if program == "bash" {
		// The shared parser refuses --debugger as authoritative because
		// its startup profile can execute code. The unresolved-body marker
		// only needs to know whether the literal stdin script also runs.
		withoutDebugger := make([]string, 0, len(argv))
		for _, arg := range argv {
			if arg != "--debugger" {
				withoutDebugger = append(withoutDebugger, arg)
			}
		}
		argv = withoutDebugger
	}
	invocation := parsePOSIXShellInvocation(program, argv)
	return invocation.recognized && invocation.mode == posixShellModeStdin && !invocation.noExec
}

func unmodeledShellRunsCommand(program string, args []*syntax.Word) bool {
	if program == "zsh" {
		return true
	}
	argv := unmodeledProjectedArgv(args)
	invocation := parsePOSIXShellInvocation(program, argv)
	return !invocation.noExec
}

func unmodeledNestedShell(program string, args []*syntax.Word, call *syntax.CallExpr, stmt *syntax.Stmt, vars map[string]string, budget *int, mark func(string)) {
	nested := &syntax.CallExpr{Args: args, Assigns: call.Assigns}
	body, options, ok := unmodeledShellBody(program, nested, vars)
	if ok && !unmodeledShellRunsCommand(program, args) {
		ok = false
	}
	if ok {
		options.stdinScript, options.stdinKnown = unmodeledStdinText(stmt)
	}
	if !ok {
		body, ok = unmodeledShellStdin(program, args, stmt)
	}
	if !ok {
		body, ok = unmodeledShellScriptArgument(program, args, stmt)
	}
	if ok {
		options.aliasDefault = program == "sh" || program == "zsh" ||
			program == "bash" && parsePOSIXShellInvocation(program, unmodeledProjectedArgv(args)).posixMode
		if program == "bash" {
			for _, assign := range call.Assigns {
				if assign.Name != nil && assign.Name.Value == "POSIXLY_CORRECT" {
					options.aliasDefault = true
				}
			}
			for _, arg := range call.Args {
				if word, known := simpleStaticWord(arg, nil); known && strings.HasPrefix(word, "POSIXLY_CORRECT=") {
					options.aliasDefault = true
				}
			}
		}
		if detector := simpleUnmodeledIn(body, FlavorsOf(program), options, budget); detector != "" {
			mark(detector)
		}
	}
}

// unmodeledShellStdin returns the script a static shell invocation runs from
// exactly one stdin redirect. The invocation and here-document readers are
// shared with the main walk.
func unmodeledShellStdin(program string, args []*syntax.Word, stmt *syntax.Stmt) (string, bool) {
	if !unmodeledShellReadsStdin(program, args) {
		return "", false
	}
	return unmodeledStdinText(stmt)
}

func unmodeledStdinText(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil || stdinRedirectCount(stmt) != 1 {
		return "", false
	}
	for _, redir := range stmt.Redirs {
		if redir.N != nil && redir.N.Value != "0" {
			continue
		}
		switch redir.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			if redir.Hdoc != nil {
				if posixHeredocDelimiterQuoted(redir.Word) {
					return unmodeledLiteralText(redir.Hdoc)
				}
				return unmodeledUnquotedHeredoc(redir.Hdoc)
			}
		case syntax.WordHdoc:
			if redir.Word != nil {
				return simpleStaticWord(redir.Word, nil)
			}
		case syntax.RdrIn:
			return unmodeledProcessSubstText(redir.Word)
		}
	}
	return "", false
}

func unmodeledShellScriptArgument(program string, args []*syntax.Word, stmt *syntax.Stmt) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	if program == "zsh" {
		for at := 1; at < len(args); at++ {
			value, static := simpleStaticWord(args[at], nil)
			if !static {
				return unmodeledProcessSubstText(args[at])
			}
			if value == "--" {
				at++
				if at >= len(args) {
					return "", false
				}
				value, static = simpleStaticWord(args[at], nil)
			}
			if static && strings.HasPrefix(value, "-") {
				continue
			}
			if static && unmodeledStdinPath(value) {
				return unmodeledStdinText(stmt)
			}
			return unmodeledProcessSubstText(args[at])
		}
		return "", false
	}
	invocation := parsePOSIXShellInvocation(program, unmodeledProjectedArgv(args))
	if !invocation.recognized || invocation.noExec || invocation.mode != posixShellModeScript || invocation.scriptIndex < 0 || invocation.scriptIndex >= len(args) {
		return "", false
	}
	word := args[invocation.scriptIndex]
	if value, static := simpleStaticWord(word, nil); static && unmodeledStdinPath(value) {
		return unmodeledStdinText(stmt)
	}
	return unmodeledProcessSubstText(word)
}

func unmodeledStdinPath(path string) bool {
	return path == "/dev/stdin" || path == "/dev/fd/0" || path == "/proc/self/fd/0"
}

func unmodeledProcessSubstText(word *syntax.Word) (string, bool) {
	if !procSubstWord(word) {
		return "", false
	}
	sub := word.Parts[0].(*syntax.ProcSubst)
	if sub.Op != syntax.CmdIn || len(sub.Stmts) == 0 {
		return "", false
	}
	var out strings.Builder
	for _, stmt := range sub.Stmts {
		body, known := unmodeledStageOutput(stmt, stageText{})
		if !known {
			return "", false
		}
		out.WriteString(body)
	}
	return out.String(), true
}

func unmodeledSubstitutionText(word *syntax.Word) (string, bool) {
	if word == nil || len(word.Parts) != 1 {
		return "", false
	}
	part := word.Parts[0]
	if quoted, ok := part.(*syntax.DblQuoted); ok {
		if len(quoted.Parts) != 1 {
			return "", false
		}
		part = quoted.Parts[0]
	}
	sub, ok := part.(*syntax.CmdSubst)
	if !ok || sub.Backquotes || sub.TempFile || sub.ReplyVar || len(sub.Stmts) > 8 {
		return "", false
	}
	var text strings.Builder
	for _, stmt := range sub.Stmts {
		body, known := unmodeledStageOutput(stmt, stageText{})
		if !known {
			return "", false
		}
		text.WriteString(body)
	}
	return strings.TrimRight(text.String(), "\n"), true
}

func unmodeledStageOutput(stmt *syntax.Stmt, in stageText) (string, bool) {
	if body, known := pipeStageOutput(stmt, in, 0); known {
		return body, true
	}
	if stmt != nil && len(stmt.Redirs) == 0 {
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Assigns) == 0 && len(call.Args) == 3 && call.Args[0].Lit() == "echo" && call.Args[1].Lit() == "-e" {
			if body, static := simpleStaticScriptWord(call.Args[2], nil); static {
				if strings.Contains(body, "\\n") && !strings.Contains(strings.ReplaceAll(body, "\\n", ""), "\\") {
					return strings.ReplaceAll(body, "\\n", "\n") + "\n", true
				}
			}
		}
	}
	if stmt != nil {
		if group, ok := stmt.Cmd.(*syntax.Block); ok && len(group.Stmts) == 1 {
			return unmodeledStageOutput(group.Stmts[0], in)
		}
	}
	if in.known {
		return "", false
	}
	return readStageInput(stmt).Text(func(word *syntax.Word, _ bool) (string, bool) {
		return simpleStaticScriptWord(word, nil)
	}, ReadUnsetIFS)
}

func unmodeledUnquotedHeredoc(word *syntax.Word) (string, bool) {
	text, literal := unmodeledLiteralText(word)
	if !literal {
		return "", false
	}
	return unescapeHeredocLiteral(text), true
}

// unmodeledLiteralText returns the text of a word made only of literal
// parts. An unquoted here-document additionally needs its literal escapes
// undone before the text is parsed as a script.
func unmodeledLiteralText(word *syntax.Word) (string, bool) {
	var text strings.Builder
	for _, part := range word.Parts {
		lit, isLit := part.(*syntax.Lit)
		if !isLit {
			return "", false
		}
		text.WriteString(lit.Value)
	}
	return text.String(), true
}

// unmodeledStages returns the stages of a pipeline, first to last.
func unmodeledStages(pipe *syntax.BinaryCmd) []*syntax.Stmt {
	var stages []*syntax.Stmt
	if inner, nested := pipe.X.Cmd.(*syntax.BinaryCmd); nested && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
		stages = append(stages, unmodeledStages(inner)...)
	} else {
		stages = append(stages, pipe.X)
	}
	return append(stages, pipe.Y)
}

// unmodeledBinders returns the names a read, mapfile, readarray or
// printf -v in stmt binds.
func unmodeledBinders(stmt *syntax.Stmt) map[string]bool {
	names := map[string]bool{}
	syntax.Walk(stmt, func(node syntax.Node) bool {
		call, isCall := node.(*syntax.CallExpr)
		if !isCall || len(call.Args) == 0 {
			return true
		}
		program, _ := simpleStaticWord(call.Args[0], nil)
		switch program {
		case "read":
			if read, parsed := ParseReadCall(call); parsed {
				for _, name := range read.Names {
					names[name] = true
				}
			}
			if len(call.Args) == 1 {
				names["REPLY"] = true
			}
		case "mapfile", "readarray":
			names[unmodeledMapfileArray(call.Args[1:])] = true
		case "printf":
			for index, arg := range call.Args[1:] {
				value, _ := simpleStaticWord(arg, nil)
				if value == "-v" && index+2 < len(call.Args) {
					if name, known := simpleStaticWord(call.Args[index+2], nil); known {
						names[name] = true
					}
				} else if strings.HasPrefix(value, "-v") && len(value) > 2 {
					names[value[2:]] = true
				}
			}
		}
		return true
	})
	return names
}

// unmodeledReachesWrite reports a write target after offset after that
// expands one of names (any name when names is nil; only an indexed one
// when indexed): an output redirect, or an operand of a writer program.
func unmodeledReachesWrite(file *syntax.File, names map[string]bool, after int, indexed, aliasDefault bool) bool {
	return unmodeledReachesWriteBy(file, func(exp *syntax.ParamExp) bool {
		return (names == nil || names[exp.Param.Value]) && (!indexed || exp.Index != nil)
	}, after, aliasDefault)
}

// unmodeledReachesWriteBy reports a write target after offset after with an
// expansion match accepts.
func unmodeledReachesWriteBy(file *syntax.File, match func(*syntax.ParamExp) bool, after int, aliasDefault bool) bool {
	expands := func(word *syntax.Word) bool {
		hit := false
		syntax.Walk(word, func(node syntax.Node) bool {
			if exp, isExp := node.(*syntax.ParamExp); isExp && exp.Param != nil && match(exp) {
				hit = true
			}
			return !hit
		})
		return hit
	}
	// A writer in a declared function may name its target through $1, $2,
	// etc. Inspect the argument at each call using the same target-word
	// predicate as a direct writer.
	functionTargets := map[string]map[int]bool{}
	aliasTargets := map[string]int{}
	aliasEnabledAt := -1
	syntax.Walk(file, func(node syntax.Node) bool {
		if assign, ok := node.(*syntax.Assign); ok && assign.Name != nil && assign.Name.Value == "POSIXLY_CORRECT" {
			aliasEnabledAt = int(assign.Pos().Offset())
		}
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) >= 2 {
			program, static := simpleStaticWord(call.Args[0], nil)
			if static && program == "set" && len(call.Args) >= 3 &&
				call.Args[1].Lit() == "-o" && call.Args[2].Lit() == "posix" {
				aliasEnabledAt = int(call.Pos().Offset())
			}
			if static && program == "shopt" && len(call.Args) >= 3 && call.Args[1].Lit() == "-s" {
				for _, arg := range call.Args[2:] {
					if option, known := simpleStaticWord(arg, nil); known && option == "expand_aliases" {
						aliasEnabledAt = int(call.Pos().Offset())
					}
				}
			}
			if static && program == "alias" {
				for _, arg := range call.Args[1:] {
					definition, known := simpleStaticWord(arg, nil)
					name, body, hasValue := strings.Cut(definition, "=")
					if !known || !hasValue {
						continue
					}
					words := strings.Fields(body)
					if len(words) != 0 && unmodeledWriters()[words[0]] {
						aliasTargets[name] = int(call.Pos().Offset())
					}
				}
			}
		}
		decl, ok := node.(*syntax.FuncDecl)
		if !ok || decl.Name == nil {
			return true
		}
		name := decl.Name.Value
		syntax.Walk(decl.Body, func(child syntax.Node) bool {
			var targets []*syntax.Word
			switch typed := child.(type) {
			case *syntax.Redirect:
				switch typed.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
					targets = []*syntax.Word{typed.Word}
				}
			case *syntax.CallExpr:
				if len(typed.Args) >= 2 {
					if program, known := simpleStaticWord(typed.Args[0], nil); known && unmodeledWriters()[program] {
						targets = unmodeledWriteTargets(program, typed.Args[1:])
					}
				}
			}
			for _, target := range targets {
				if target == nil {
					continue
				}
				syntax.Walk(target, func(part syntax.Node) bool {
					if exp, ok := part.(*syntax.ParamExp); ok && exp.Param != nil {
						if index, err := strconv.Atoi(exp.Param.Value); err == nil && index >= 1 && index <= 9 {
							if functionTargets[name] == nil {
								functionTargets[name] = map[int]bool{}
							}
							functionTargets[name][index] = true
						}
					}
					return true
				})
			}
			return true
		})
		return true
	})
	reached := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if reached {
			return false
		}
		switch typed := node.(type) {
		case *syntax.Redirect:
			if int(typed.Pos().Offset()) < after || typed.Word == nil {
				return true
			}
			switch typed.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
				reached = expands(typed.Word)
			}
		case *syntax.CallExpr:
			if len(typed.Args) < 2 || int(typed.Pos().Offset()) < after {
				return true
			}
			if program, known := simpleStaticWord(typed.Args[0], nil); known && unmodeledWriters()[program] {
				for _, arg := range unmodeledWriteTargets(program, typed.Args[1:]) {
					if expands(arg) {
						reached = true
					}
				}
			} else if known && program == "eval" && len(typed.Args) == 2 {
				var prefix string
				syntax.Walk(typed.Args[1], func(part syntax.Node) bool {
					if prefix == "" {
						if lit, ok := part.(*syntax.Lit); ok {
							prefix = lit.Value
						}
					}
					return true
				})
				words := strings.Fields(prefix)
				if len(words) != 0 && unmodeledWriters()[words[0]] && expands(typed.Args[1]) {
					reached = true
				}
			} else if known {
				for index := range functionTargets[program] {
					if index < len(typed.Args) && expands(typed.Args[index]) {
						reached = true
					}
				}
				if declaredAt, aliased := aliasTargets[program]; aliased && (aliasDefault || aliasEnabledAt >= 0 && aliasEnabledAt < int(typed.Pos().Offset())) && declaredAt < int(typed.Pos().Offset()) {
					for _, arg := range typed.Args[1:] {
						if expands(arg) {
							reached = true
						}
					}
				}
			}
		}
		return !reached
	})
	return reached
}

// unmodeledMapfileArray returns the array a mapfile or readarray call fills.
func unmodeledMapfileArray(args []*syntax.Word) string {
	name := "MAPFILE"
	for index := 0; index < len(args); index++ {
		value, known := simpleStaticWord(args[index], nil)
		if !known {
			continue
		}
		if strings.HasPrefix(value, "-") && len(value) > 1 {
			if strings.ContainsAny(value[len(value)-1:], "dnOsuC") && index+1 < len(args) {
				index++
			}
			continue
		}
		name = value
	}
	return name
}

// unmodeledElementName returns the array a word NAME[...] of a binding
// builtin writes an element of, "" for none.
func unmodeledElementName(args []*syntax.Word, arrays map[string]bool) string {
	for _, arg := range args {
		value, known := simpleStaticWord(arg, nil)
		if !known {
			continue
		}
		value = strings.TrimPrefix(value, "-v")
		if name, _, indexed := strings.Cut(value, "["); indexed && arrays[name] {
			return name
		}
	}
	return ""
}

// unmodeledMapfileOptions reports a mapfile or readarray call with an option
// whose effect the walk does not read (-O, -C, -u) or an option word known
// only at run time. -s with a static count is read (MapfileCall.Elements);
// the value of an option is not an option word (rel-1-0-10:GAP-2531).
func unmodeledMapfileOptions(args []*syntax.Word) bool {
	for index := 0; index < len(args); index++ {
		value, known := simpleStaticWord(args[index], nil)
		if !known {
			return true
		}
		if value == "--" || !strings.HasPrefix(value, "-") || value == "-" {
			break
		}
		for at := 1; at < len(value); at++ {
			letter := value[at]
			if strings.IndexByte("OCu", letter) >= 0 {
				return true
			}
			if strings.IndexByte("dns", letter) >= 0 {
				if at == len(value)-1 {
					index++
					if index < len(args) {
						if _, static := simpleStaticWord(args[index], nil); !static {
							return true
						}
					}
				}
				break
			}
		}
	}
	return false
}

// unmodeledZshIndexDiffers reports an array index whose element zsh and bash
// may read differently: not @ or * (every element in both), not a literal 0
// (no element in zsh, element 0 in bash; an element 0 the walk holds no value
// for is T9) and not a literal count from the end (-1 is the last element in
// both) (rel-1-0-10:GAP-2531).
func unmodeledZshIndexDiffers(index syntax.ArithmExpr) bool {
	switch typed := index.(type) {
	case *syntax.Word:
		switch typed.Lit() {
		case "@", "*", "0":
			return false
		}
	case *syntax.UnaryArithm:
		if word, isWord := typed.X.(*syntax.Word); isWord && typed.Op == syntax.Minus && !typed.Post &&
			word.Lit() != "" && strings.Trim(word.Lit(), "0123456789") == "" {
			return false
		}
	}
	return true
}

// unmodeledArrayValues are the elements of one array that its array
// assignments give a value the walk does not hold: an expansion or a glob
// (rel-1-0-10:GAP-2558). The walk binds no element of an array assignment.
type unmodeledArrayValues struct {
	// any: such an element sits where the reading does not know its
	// position (an append, a key made at run time, after an element that
	// may stand for any number of elements).
	any bool
	// at are the positions of such elements in bash, zshAt in zsh (an
	// element assignment a[N] is position N in bash, N-1 in zsh).
	at, zshAt map[int]bool
	// length is the number of elements when one assignment of known
	// positions sets them all, -1 otherwise.
	length int
}

// add records the elements of an array assignment.
func (values *unmodeledArrayValues) add(assign *syntax.Assign) {
	position, unplaced := 0, assign.Append
	defer func() {
		if values.length != 0 || unplaced {
			values.length = -1
			return
		}
		values.length = position
	}()
	for _, elem := range assign.Array.Elems {
		if elem.Index != nil {
			key, isWord := elem.Index.(*syntax.Word)
			at, err := 0, error(nil)
			if isWord {
				at, err = strconv.Atoi(key.Lit())
			}
			if !isWord || err != nil || at < 0 {
				unplaced = true
			}
			position = at
		}
		if elem.Value == nil {
			continue
		}
		unheld, many := unmodeledElementValue(elem.Value)
		if unheld {
			if unplaced || many {
				values.any = true
			} else {
				values.at[position], values.zshAt[position] = true, true
			}
		}
		unplaced = unplaced || many
		position++
	}
}

// held reports an array with an element the walk holds no value for.
func (values *unmodeledArrayValues) held() bool {
	return values != nil && (values.any || len(values.at) != 0 || len(values.zshAt) != 0)
}

// reads reports an expansion of the array that may read such an element:
// the bare name is element 0 in bash and every element in zsh, @ and * every
// element, a literal index N element N in bash and N-1 in zsh, any other
// index any element.
func (values *unmodeledArrayValues) reads(exp *syntax.ParamExp, flavors ShellFlavors) bool {
	if values.any {
		return true
	}
	if exp.Index == nil {
		return flavors.Has(FlavorZsh) && len(values.zshAt) != 0 || flavors.Has(FlavorBash) && values.at[0]
	}
	if unary, isUnary := exp.Index.(*syntax.UnaryArithm); isUnary && unary.Op == syntax.Minus && !unary.Post {
		// A count from the end: the same element in bash and zsh.
		word, isWord := unary.X.(*syntax.Word)
		back, err := 0, error(nil)
		if isWord {
			back, err = strconv.Atoi(word.Lit())
		}
		if !isWord || err != nil || values.length <= 0 {
			return true
		}
		return values.length-back >= 0 && values.at[values.length-back]
	}
	word, isWord := exp.Index.(*syntax.Word)
	if !isWord {
		return true
	}
	at, err := strconv.Atoi(word.Lit())
	if err != nil || at < 0 {
		return true
	}
	return flavors.Has(FlavorBash) && values.at[at] || flavors.Has(FlavorZsh) && at >= 1 && values.zshAt[at-1]
}

// addElement records an element assignment NAME[N]=VALUE: the walk does not
// bind an element from a value it does not hold (rel-1-0-10:GAP-2558).
func (values *unmodeledArrayValues) addElement(assign *syntax.Assign) {
	values.length = -1
	if unheld, _ := unmodeledElementValue(assign.Value); !unheld {
		return
	}
	at, err := strconv.Atoi(unmodeledIndexLit(assign.Index))
	if err != nil || at < 0 {
		values.any = true
		return
	}
	values.at[at] = true
	if at >= 1 {
		values.zshAt[at-1] = true
	}
}

// unmodeledIndexLit is the literal text of an array index, "" for none.
func unmodeledIndexLit(index syntax.ArithmExpr) string {
	if word, isWord := index.(*syntax.Word); isWord {
		return word.Lit()
	}
	return ""
}

// unmodeledDerivedActive keeps a copied name only when no fixed assignment
// after every source has replaced it before this read. A function may run
// after its declaration, and a loop may repeat, so textual order cannot
// settle a source or read inside either body.
func unmodeledDerivedActive(sources, fixed []int, at int, dynamicOrder bool) bool {
	if dynamicOrder {
		return true
	}
	latestFixed := -1
	for _, pos := range fixed {
		if pos < at && pos > latestFixed {
			latestFixed = pos
		}
	}
	for _, pos := range sources {
		if pos <= at && pos > latestFixed {
			return true
		}
	}
	return false
}

// unmodeledDeriveNames adds names assigned or read from an unheld element.
// Eight passes cover a bounded chain of copies through reverse-declared
// functions without scanning unboundedly on the gateway path.
func unmodeledDeriveNames(file *syntax.File, stmtOf map[syntax.Command]*syntax.Stmt, reads func(*syntax.ParamExp) bool, derived map[string]bool, sources map[string][]int, functionSource map[string]bool, insideDynamic, insideLoop map[int]bool, sourceFunction map[int]string, functionCalls map[string][]int, indirectFunctions map[string]bool, zsh bool) bool {
	sourceCount := 0
	mark := func(name string, at int) {
		derived[name] = true
		positions := []int{at}
		if function := sourceFunction[at]; function != "" && indirectFunctions[function] {
			functionSource[name] = true
		} else if function := sourceFunction[at]; function != "" && !insideLoop[at] && len(functionCalls[function]) != 0 {
			positions = functionCalls[function]
			for _, callAt := range positions {
				if insideDynamic[callAt] {
					functionSource[name] = true
				}
			}
		} else if insideDynamic[at] {
			functionSource[name] = true
		}
		for _, pos := range positions {
			seen := false
			for _, prior := range sources[name] {
				if prior == pos {
					seen = true
					break
				}
			}
			if !seen {
				sources[name] = append(sources[name], pos)
				sourceCount++
			}
		}
	}
	readsWord := func(word *syntax.Word) bool {
		hit := false
		syntax.Walk(word, func(node syntax.Node) bool {
			if exp, isExp := node.(*syntax.ParamExp); isExp && exp.Param != nil && reads(exp) {
				hit = true
			}
			return !hit
		})
		return hit
	}
	// ReadInputOf is the walk's source reader. Give it the group and pipe
	// context of a builtin so a read in { } or the last stage sees the
	// same here-document, process substitution or printf input.
	around := map[*syntax.CallExpr][]*syntax.Redirect{}
	pipe := map[*syntax.CallExpr]*syntax.Stmt{}
	functions := map[string]*syntax.Stmt{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, ok := node.(*syntax.FuncDecl); ok && decl.Name != nil {
			functions[decl.Name.Value] = decl.Body
		}
		return true
	})
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		if len(stmt.Redirs) != 0 && stmt.Cmd != nil {
			syntax.Walk(stmt.Cmd, func(child syntax.Node) bool {
				if call, ok := child.(*syntax.CallExpr); ok {
					around[call] = append(around[call], stmt.Redirs...)
				}
				return true
			})
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) != 0 {
				if name, static := simpleStaticWord(call.Args[0], nil); static && functions[name] != nil {
					syntax.Walk(functions[name], func(child syntax.Node) bool {
						if inner, ok := child.(*syntax.CallExpr); ok {
							around[inner] = append(around[inner], stmt.Redirs...)
						}
						return true
					})
				}
			}
		}
		if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && (binary.Op == syntax.Pipe || binary.Op == syntax.PipeAll) {
			stages := unmodeledStages(binary)
			if len(stages) > 1 {
				last := stages[len(stages)-1]
				input := stages[len(stages)-2]
				if len(stages) > 2 {
					passthrough := true
					for _, middle := range stages[1 : len(stages)-1] {
						call, ok := middle.Cmd.(*syntax.CallExpr)
						if !ok || len(middle.Redirs) != 0 || len(call.Args) != 1 {
							passthrough = false
							break
						}
						name, static := simpleStaticWord(call.Args[0], nil)
						if !static || name != "cat" {
							passthrough = false
							break
						}
					}
					if passthrough {
						input = stages[0]
					}
				}
				syntax.Walk(last, func(child syntax.Node) bool {
					if call, ok := child.(*syntax.CallExpr); ok {
						pipe[call] = input
					}
					return true
				})
			}
		}
		return true
	})
	readsInput := func(call *syntax.CallExpr, fd string) bool {
		stmt := stmtOf[call]
		if stmt == nil {
			return false
		}
		input := ReadInputOf(stmt.Redirs, around[call], pipe[call], fd)
		lookupFD := fd
		if !input.Known && fd == "0" {
			for _, redir := range stmt.Redirs {
				if redir.Op != syntax.DplIn || redir.N != nil && redir.N.Value != "0" {
					continue
				}
				if copyFD, static := simpleStaticWord(redir.Word, nil); static && copyFD != "0" {
					input = ReadInputOf(stmt.Redirs, around[call], pipe[call], copyFD)
					lookupFD = copyFD
				}
			}
		}
		if !input.Known {
			for _, prior := range file.Stmts {
				if prior.Pos().Offset() >= stmt.Pos().Offset() {
					break
				}
				if exec, ok := prior.Cmd.(*syntax.CallExpr); ok && len(exec.Args) == 1 {
					if program, static := simpleStaticWord(exec.Args[0], nil); static && program == "exec" {
						if saved := ReadInputOf(nil, prior.Redirs, nil, lookupFD); saved.Known {
							input = saved
						}
					}
				}
			}
		}
		if !input.Known {
			// Bash's exec {name}< opens a descriptor chosen at run time and
			// stores its number in name. A later read -u "$name" uses the
			// same descriptor even though ParseReadCall cannot name its number.
			if len(call.Args) >= 4 {
				for index := 1; index+1 < len(call.Args); index++ {
					option, static := simpleStaticWord(call.Args[index], nil)
					if !static || option != "-u" {
						continue
					}
					var name string
					syntax.Walk(call.Args[index+1], func(node syntax.Node) bool {
						if exp, ok := node.(*syntax.ParamExp); ok && exp.Param != nil {
							name = exp.Param.Value
						}
						return true
					})
					if name != "" {
						for _, prior := range file.Stmts {
							if prior.Pos().Offset() >= stmt.Pos().Offset() {
								break
							}
							if exec, ok := prior.Cmd.(*syntax.CallExpr); ok && len(exec.Args) == 1 && exec.Args[0].Lit() == "exec" {
								for _, redir := range prior.Redirs {
									if redir.N != nil && strings.Trim(redir.N.Value, "{}") == name && redir.Word != nil && readsWord(redir.Word) {
										return true
									}
								}
							}
						}
					}
				}
			}
			for _, redir := range stmt.Redirs {
				n := "0"
				if redir.N != nil {
					n = redir.N.Value
				}
				if n != fd {
					continue
				}
				switch redir.Op {
				case syntax.WordHdoc, syntax.RdrIn:
					if redir.Word != nil && (redir.Op == syntax.WordHdoc || procSubstWord(redir.Word)) {
						if readsWord(redir.Word) {
							return true
						}
					}
				case syntax.Hdoc, syntax.DashHdoc:
					if redir.Hdoc != nil && readsWord(redir.Hdoc) {
						return true
					}
				}
			}
			if zsh && pipe[call] != nil {
				if stageCall, ok := pipe[call].Cmd.(*syntax.CallExpr); ok && len(stageCall.Assigns) == 0 && len(pipe[call].Redirs) == 0 && len(stageCall.Args) >= 2 {
					program, p := simpleStaticWord(stageCall.Args[0], nil)
					from := 1
					if stageCall.Args[1].Lit() == "-r" {
						from++
					}
					if from < len(stageCall.Args) && stageCall.Args[from].Lit() == "--" {
						from++
					}
					if p && program == "print" && from < len(stageCall.Args) {
						for _, word := range stageCall.Args[from:] {
							if readsWord(word) {
								return true
							}
						}
					}
				}
			}
			return false
		}
		for _, part := range input.parts {
			if part.word != nil && readsWord(part.word) {
				return true
			}
		}
		return false
	}
	for range 8 {
		before := sourceCount
		syntax.Walk(file, func(node syntax.Node) bool {
			switch typed := node.(type) {
			case *syntax.Assign:
				if typed.Name != nil && typed.Array == nil && typed.Index == nil && typed.Value != nil && readsWord(typed.Value) {
					mark(typed.Name.Value, int(typed.Pos().Offset()))
				}
			case *syntax.CallExpr:
				if binding, isPrintf := parseSimplePrintfBinding(typed); isPrintf {
					for _, arg := range typed.Args {
						if readsWord(arg) {
							mark(binding.name, int(typed.Pos().Offset()))
						}
					}
				}
				if read, parsed := ParseReadCall(typed); parsed && readsInput(typed, read.FD) {
					for _, name := range read.Names {
						mark(name, int(typed.Pos().Offset()))
					}
				}
				if mapfile, parsed := ParseMapfileCall(typed); parsed && readsInput(typed, mapfile.FD) {
					mark(mapfile.Array, int(typed.Pos().Offset()))
				}
			}
			return true
		})
		if sourceCount == before {
			return true
		}
	}
	return false
}

// unmodeledElementValue reports an array element word the walk holds no
// value for (one that expands, or an unquoted glob or brace), and whether it
// may stand for another number of elements than one (an unquoted expansion,
// a glob or a brace).
func unmodeledElementValue(word *syntax.Word) (unheld, many bool) {
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(typed.Value, "*?[{") {
				unheld, many = true, true
			}
		case *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if _, static := simpleStaticWord(&syntax.Word{Parts: []syntax.WordPart{typed}}, nil); !static {
				unheld = true
			}
			for _, inner := range typed.Parts {
				// "$@" and "${p[@]}" stand for one word per element.
				if exp, isExp := inner.(*syntax.ParamExp); isExp && exp.Param != nil && (exp.Param.Value == "@" || unmodeledIndexLit(exp.Index) == "@") {
					many = true
				}
			}
		default:
			unheld, many = true, true
		}
	}
	if !unheld {
		if _, static := simpleStaticWord(word, nil); !static {
			unheld = true
		}
	}
	return unheld, many
}

// unmodeledWriteTargets returns the words of a writer program's arguments
// that may name a file it writes (rel-1-0-10:GAP-2531): for cp, mv, ln,
// install and rsync the destination (the last operand, or the value of
// -t/--target-directory), for dd an of= operand, for sed without
// -i/--in-place a script word that may hold a w command, for curl and wget
// the value of an option that names an output file, an option word read by
// the literal text it starts with (unmodeledOptionText); for the other
// writers every argument. Another option word made at run time is read as no
// option, as the walk reads it.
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

// unmodeledPrintfDynamic reports a printf whose option words before the
// format, or whose -v name, the call computes at run time: a word that
// expands only names the call assigns, one of them a value the walk cannot
// read. A word from the environment ($fmt the call never sets) is the
// format of an ordinary printf, not a binding of the call.
func unmodeledPrintfDynamic(args []*syntax.Word, literals map[string]string, assigned map[string]bool) bool {
	computed := func(word *syntax.Word) bool {
		names := 0
		local := true
		syntax.Walk(word, func(node syntax.Node) bool {
			switch typed := node.(type) {
			case *syntax.ParamExp:
				if typed.Param != nil {
					names++
					local = local && assigned[typed.Param.Value]
				}
			case *syntax.CmdSubst, *syntax.ProcSubst:
				names++
			}
			return true
		})
		return names != 0 && local
	}
	for index, arg := range args {
		value, known := simpleStaticWord(arg, literals)
		if !known {
			return computed(arg)
		}
		if value == "-v" {
			if index+1 < len(args) {
				_, named := simpleStaticWord(args[index+1], literals)
				return !named && computed(args[index+1])
			}
			return false
		}
		if !strings.HasPrefix(value, "-") || value == "--" {
			return false
		}
	}
	return false
}

// unmodeledWritesArray reports builtin words that may write an element of
// the array name: a word that spells it, or one known only at run time.
func unmodeledWritesArray(args []*syntax.Word, name string) bool {
	for _, arg := range args {
		value, known := simpleStaticWord(arg, nil)
		if !known || simpleSpellsIdentifier(value, name) {
			return true
		}
	}
	return false
}

// unmodeledIFSUnknown reports a read that an IFS the full reading cannot
// value may reach (simpleScriptIFSValues): the walk leaves it unbound.
func unmodeledIFSUnknown(file *syntax.File, call *syntax.CallExpr) bool {
	if _, exact := simpleScriptIFSValues(file, call); !exact {
		return true
	}
	// The straight-line reading follows the IFS of top-level statements
	// only: one a function called before the read sets is unmodeled there
	// (simpleIFSRunsBefore: a call after the read sets it too late,
	// rel-1-0-10:GAP-2532).
	_, calledBefore := simpleIFSRunsBefore(file, call)
	var functions []*syntax.FuncDecl
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, isDecl := node.(*syntax.FuncDecl); isDecl {
			functions = append(functions, decl)
		}
		return true
	})
	for _, decl := range functions {
		if decl.Name != nil && simpleSpellsIFSIn(decl.Body) && calledBefore(decl.Name.Value) {
			return true
		}
	}
	return false
}

// unmodeledShellBody returns the -c body of a shell call and the options of
// the shell that runs it.
func unmodeledShellBody(program string, call *syntax.CallExpr, vars map[string]string) (string, unmodeledOptions, bool) {
	var options unmodeledOptions
	options.lastStage = program == "ksh" || program == "mksh" || program == "ksh93"
	for _, assign := range call.Assigns {
		if assign.Name != nil && (assign.Name.Value == "BASHOPTS" || assign.Name.Value == "SHELLOPTS") {
			options.lastStage = true
		}
	}
	for index := 1; index < len(call.Args); index++ {
		value, known := simpleStaticWord(call.Args[index], nil)
		if !known {
			return "", options, false
		}
		switch {
		case value == "-O" || value == "+O" || program != "zsh" && (value == "-o" || value == "+o"):
			// A shell option by flag: the walk reads lastpipe only from
			// the body text.
			options.lastStage = true
			index++
			continue
		case program == "zsh" && (value == "-o" || value == "+o"):
			options.zshOptions = true
			index++
			continue
		case program == "zsh" && (strings.HasPrefix(value, "--") || strings.HasPrefix(value, "-") && strings.Contains(value, "y")):
			options.zshOptions = true
		}
		if strings.HasPrefix(value, "-") && !strings.HasPrefix(value, "--") && strings.Contains(value, "c") {
			if index+1 >= len(call.Args) {
				return "", options, false
			}
			body, static := simpleStaticScriptWord(call.Args[index+1], vars)
			if !static {
				body, static = unmodeledSubstitutionText(call.Args[index+1])
			}
			return body, options, static
		}
		if !strings.HasPrefix(value, "-") && !strings.HasPrefix(value, "+") {
			return "", options, false
		}
	}
	return "", options, false
}
