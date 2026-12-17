// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// simplePrintfBinding is a printf -v NAME FORMAT [ARGUMENTS] statement the
// walk follows: printf gives NAME the text it formats, which the walk
// computes when the format and every argument are static and the format
// holds only text, %s and %% (rel-1-0-10:GAP-2480). Any other call keeps
// the reading it had: NAME as it was before the call.
type simplePrintfBinding struct {
	name   string
	format *syntax.Word
	args   []*syntax.Word
	// dashdash marks a -- before the format: a format that starts with a
	// dash is then text, not an option.
	dashdash bool
	// attached marks -vNAME: bash binds NAME, zsh prints the word as the
	// format and NAME keeps its value (rel-1-0-6:GAP-0628).
	attached bool
	// readonly marks a name the script may make read-only: printf -v then
	// fails and the name keeps its value.
	readonly bool
}

// simplePrintfOwnRule are names the walk binds by their own rule
// (CallBindsUserNames, simpleCallReadsHome, simpleCallMayChangeIFS, the
// folder tracking): printf -v of one is left to that rule.
var simplePrintfOwnRule = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"USER": true, "LOGNAME": true, "HOME": true, "IFS": true, "PWD": true, "OLDPWD": true,
	}
})

// parseSimplePrintfBinding reads printf -v NAME [--] FORMAT [ARGUMENTS] and
// printf -vNAME [--] FORMAT [ARGUMENTS], also after builtin or command. ok
// is false for any other call, a
// call with a prefix assignment, a name that is not a plain variable (an
// array element has its own marker, T5) and a name of simplePrintfOwnRule.
func parseSimplePrintfBinding(call *syntax.CallExpr) (binding simplePrintfBinding, ok bool) {
	if call == nil || len(call.Assigns) != 0 {
		return simplePrintfBinding{}, false
	}
	// builtin printf and command printf run the builtin, as ParseReadCall
	// reads builtin read (rel-1-0-10:GAP-2472).
	at := 0
	for at < len(call.Args) {
		word, static := simpleStaticWord(call.Args[at], nil)
		if !static {
			return simplePrintfBinding{}, false
		}
		if word != "builtin" && word != "command" {
			break
		}
		at++
	}
	if at+2 >= len(call.Args) {
		return simplePrintfBinding{}, false
	}
	if program, _ := simpleStaticWord(call.Args[at], nil); program != "printf" {
		return simplePrintfBinding{}, false
	}
	option, static := simpleStaticWord(call.Args[at+1], nil)
	if !static || !strings.HasPrefix(option, "-v") {
		return simplePrintfBinding{}, false
	}
	next := at + 2
	if option == "-v" {
		name, static := simpleStaticWord(call.Args[next], nil)
		if !static {
			return simplePrintfBinding{}, false
		}
		binding.name = name
		next++
	} else {
		binding.name, binding.attached = option[2:], true
	}
	if next < len(call.Args) {
		if word, static := simpleStaticWord(call.Args[next], nil); static && word == "--" {
			binding.dashdash = true
			next++
		}
	}
	if next >= len(call.Args) || !simpleVariableName(binding.name) || simplePrintfOwnRule()[binding.name] {
		return simplePrintfBinding{}, false
	}
	binding.format, binding.args = call.Args[next], call.Args[next+1:]
	return binding, true
}

// value returns the text printf assigns with vars the variables where it
// runs, ok false when the walk cannot compute it: a word that is not static,
// a format with an escape or a conversion other than %s, an option word for
// a format, or more text than a scalar the walk holds. As printf does, the
// format is used again while arguments remain, and a %s past the last
// argument is empty.
func (binding simplePrintfBinding) value(vars map[string]string) (string, bool) {
	format, static := simpleStaticWord(binding.format, vars)
	if !static || !binding.dashdash && strings.HasPrefix(format, "-") {
		return "", false
	}
	args := make([]string, len(binding.args))
	for index, arg := range binding.args {
		value, static := simpleStaticWord(arg, vars)
		if !static {
			return "", false
		}
		args[index] = value
	}
	var out strings.Builder
	used := 0
	for {
		conversions := 0
		for index := 0; index < len(format); index++ {
			char := format[index]
			switch {
			case char == '\\':
				return "", false
			case char != '%':
				out.WriteByte(char)
			case index+1 < len(format) && format[index+1] == '%':
				out.WriteByte('%')
				index++
			case index+1 < len(format) && format[index+1] == 's':
				conversions++
				if used < len(args) {
					out.WriteString(args[used])
					used++
				}
				index++
			default:
				return "", false
			}
			if out.Len() > maxScalarBytes {
				return "", false
			}
		}
		if conversions == 0 || used >= len(args) {
			return out.String(), true
		}
	}
}

// apply returns the states after the call, the first the one where printf
// sets the name: the value it formats (none when the value is not one the
// walk can use as a word: whitespace or a glob character), with an array of
// that name no longer held. The state before the call stays a reading too
// where the call may set nothing: a name the script may make read-only,
// zsh with -vNAME, and any shell but a named bash or zsh. dash, busybox sh,
// ksh and mksh have no printf -v, and sh is dash on many systems; the hook
// does not know the shell of the call itself, so at the top level, as for
// mapfile, the value before the call stays a reading. A value the walk
// cannot compute leaves the state as it was.
func (binding simplePrintfBinding) apply(state simpleShellState, flavors ShellFlavors, interpreter string) []simpleShellState {
	value, known := binding.value(state.vars)
	if !known {
		return []simpleShellState{state}
	}
	next := state.clone()
	simpleClearArray(next.vars, binding.name)
	if !strings.ContainsAny(value, " \t\n*?[") {
		next.vars[binding.name] = value
	}
	out := []simpleShellState{next}
	switch path.Base(interpreter) {
	case "bash", "zsh":
		if binding.readonly || binding.attached && flavors.Has(FlavorZsh) {
			out = append(out, state)
		}
	default:
		out = append(out, state)
	}
	return out
}

// simpleMayBeReadonly reports a declaration of the script (decls) that may
// make name read-only: readonly, or declare, typeset, local or export with an
// option word that holds r or is not static, naming it or a word that is not
// static.
func simpleMayBeReadonly(decls []*syntax.DeclClause, name string) bool {
	for _, decl := range decls {
		if decl.Variant == nil {
			continue
		}
		readonly := decl.Variant.Value == "readonly"
		names := false
		for _, arg := range decl.Args {
			switch {
			case arg.Naked && arg.Value != nil:
				value, static := simpleStaticWord(arg.Value, nil)
				if !static || strings.HasPrefix(value, "-") && strings.Contains(value, "r") {
					readonly = true
				}
				names = names || !static || value == name
			case arg.Name != nil:
				names = names || arg.Name.Value == name
			}
		}
		if readonly && names {
			return true
		}
	}
	return false
}

// aliasPrefixPrograms are commands that make a name read-only from words the
// call site of an alias supplies.
var aliasPrefixPrograms = sync.OnceValue(func() map[string]bool {
	return map[string]bool{"declare": true, "typeset": true, "local": true, "export": true, "readonly": true, "eval": true}
})

// simpleMayBeReadonlyScript also covers readonly reached through a wrapper
// or static eval text. A reset is a proof of a fixed value only when it can
// actually bind the name; an unclassified readonly spelling fails closed.
func simpleMayBeReadonlyScript(file *syntax.File, decls []*syntax.DeclClause, name string) bool {
	if simpleMayBeReadonly(decls, name) {
		return true
	}
	// aliasNames holds every alias the script defines, so an alias whose body
	// is only another alias is also treated as a command prefix.
	aliasNames := map[string]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 1 {
			if first, _ := simpleStaticWord(call.Args[0], nil); first == "alias" {
				for _, arg := range call.Args[1:] {
					if text, known := simpleStaticWord(arg, nil); known {
						name, _, _ := strings.Cut(text, "=")
						aliasNames[name] = true
					}
				}
			}
		}
		return true
	})
	var walk func(*syntax.File, int) bool
	walk = func(body *syntax.File, depth int) bool {
		if depth > 8 {
			return true
		}
		found := false
		syntax.Walk(body, func(node syntax.Node) bool {
			if found {
				return false
			}
			if decl, ok := node.(*syntax.DeclClause); ok && simpleMayBeReadonly([]*syntax.DeclClause{decl}, name) {
				found = true
				return false
			}
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			syntax.Walk(call.Args[0], func(part syntax.Node) bool {
				if _, ok := part.(*syntax.ParamExp); ok {
					found = true
				}
				return true
			})
			if found {
				return false
			}
			program, args, static := simpleShellProgramArgs(call.Args, nil)
			if !static {
				found = true
				return false
			}
			// A readonly declaration in text the shell may run can prevent a
			// later assignment from resetting a guarded value. Inspect known
			// action/callback/alias text; unknown sourced text stays uncertain.
			readBody := func(arg *syntax.Word) bool {
				text, known := simpleStaticWord(arg, nil)
				if !known {
					return true
				}
				parsed, ok := shellparse.Parse(text)
				return !ok || walk(parsed, depth+1)
			}
			switch program {
			case "source", ".":
				found = true
				return false
			case "trap":
				if len(args) == 0 {
					return true
				}
				action := 0
				option, known := simpleStaticWord(args[0], nil)
				if !known {
					found = true
					return false
				}
				switch option {
				case "-l", "-p":
					return true
				case "--":
					action++
				}
				if action < len(args) {
					found = readBody(args[action])
				}
				return !found
			case "mapfile", "readarray":
				for i := 0; i < len(args); i++ {
					option, known := simpleStaticWord(args[i], nil)
					if !known {
						found = true
						return false
					}
					if option == "-C" {
						if i+1 >= len(args) || readBody(args[i+1]) {
							found = true
							return false
						}
						i++ // Another -C later may replace this callback.
						continue
					}
					if strings.HasPrefix(option, "-") && !strings.HasPrefix(option, "--") && strings.Contains(option[1:], "C") {
						found = true // Grouped or attached -C: keep the callback uncertain.
						return false
					}
				}
				return true
			case "alias":
				for _, arg := range args {
					definition, known := simpleStaticWord(arg, nil)
					if !known {
						found = true
						return false
					}
					_, body, assigned := strings.Cut(definition, "=")
					if !assigned {
						continue
					}
					parsed, ok := shellparse.Parse(body)
					if !ok || walk(parsed, depth+1) {
						found = true
						return false
					}
					// An alias may supply only the command prefix; its call site
					// supplies the name to make readonly. No fixed operand here
					// means the later expansion can still bind this name.
					prefix := false
					syntax.Walk(parsed, func(node syntax.Node) bool {
						if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) != 0 {
							// A bare declare, typeset, local, eval or another alias as
							// the whole body: the call site supplies -r or readonly text.
							first, static := simpleStaticWord(call.Args[0], nil)
							if !static || first == "eval" || len(call.Args) == 1 && (aliasPrefixPrograms()[first] || aliasNames[first]) {
								prefix = true
								return false
							}
							return true
						}
						decl, ok := node.(*syntax.DeclClause)
						if !ok || decl.Variant == nil {
							return true
						}
						readonly := decl.Variant.Value == "readonly"
						named := false
						for _, arg := range decl.Args {
							if arg.Name != nil {
								named = true
							}
							if arg.Naked && arg.Value != nil {
								value, static := simpleStaticWord(arg.Value, nil)
								if !static {
									prefix = true
									return false
								}
								if strings.HasPrefix(value, "-") {
									readonly = readonly || strings.Contains(value, "r")
								} else {
									named = true
								}
							}
						}
						// The call site may add -r or a readonly name to any declaration.
						prefix = !named
						return !prefix
					})
					if prefix {
						found = true
						return false
					}
				}
				return true
			}
			if program == "eval" {
				words := make([]string, 0, len(args))
				for _, arg := range args {
					word, static := simpleStaticWord(arg, nil)
					if !static {
						found = true
						return false
					}
					words = append(words, word)
				}
				if len(words) != 0 && words[0] == "--" {
					words = words[1:]
				}
				parsed, ok := shellparse.Parse(strings.Join(words, " "))
				found = !ok || walk(parsed, depth+1)
				return !found
			}
			if program != "readonly" && program != "declare" && program != "local" && program != "typeset" && program != "export" {
				return true
			}
			readonly := program == "readonly"
			names := false
			for _, arg := range args {
				word, known := simpleStaticWord(arg, nil)
				if !known {
					found = true
					return false
				}
				if strings.HasPrefix(word, "-") {
					readonly = readonly || strings.Contains(word, "r")
					continue
				}
				names = names || word == name || strings.HasPrefix(word, name+"=")
			}
			found = readonly && names
			return !found
		})
		return found
	}
	return walk(file, 0)
}
