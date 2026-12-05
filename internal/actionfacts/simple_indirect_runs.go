// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// simpleIndirectFunctionRuns is deliberately a whole-script uncertainty
// marker. A parsed call site is a sound function timeline only when every
// function run is a literal call. These constructs can run a function later,
// including from text or state the syntax tree cannot enumerate. In that
// case every declared function may run after its declaration.
type simpleIndirectRunFacts struct {
	uncertain bool
	functions map[string]bool
}

func simpleIndirectFunctionRuns(file *syntax.File) simpleIndirectRunFacts {
	declared := map[string]bool{}
	uncertain := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.FuncDecl:
			if typed.Name != nil {
				name := typed.Name.Value
				declared[name] = true
				if name == "command_not_found_handle" || name == "command_not_found_handler" ||
					name == "zshaddhistory" || name == "zsh_directory_name" || strings.HasPrefix(name, "TRAP") ||
					name == "precmd" || name == "preexec" || name == "chpwd" ||
					name == "zshexit" || name == "periodic" {
					uncertain = true
				}
			}
		case *syntax.Assign:
			if typed.Name != nil && (strings.HasSuffix(typed.Name.Value, "_functions") ||
				typed.Name.Value == "functions" || typed.Name.Value == "aliases" ||
				typed.Name.Value == "BASH_ALIASES" || typed.Name.Value == "galiases" ||
				typed.Name.Value == "saliases") {
				uncertain = true
			}
			if typed.Name != nil && typed.Value != nil {
				switch typed.Name.Value {
				case "PS4", "PROMPT", "RPROMPT", "PS1", "RPS1":
					// These words can be expanded as shell text later by
					// xtrace or zsh prompt substitution.
					value, static := simpleStaticWord(typed.Value, nil)
					if !static || strings.ContainsAny(value, "$`") {
						uncertain = true
					}
				}
			}
		case *syntax.ArithmCmd:
			if simpleArithmeticTextMayRun(typed.X) {
				uncertain = true
			}
		case *syntax.ArithmExp:
			if simpleArithmeticTextMayRun(typed.X) {
				uncertain = true
			}
		case *syntax.LetClause:
			for _, expr := range typed.Exprs {
				if simpleArithmeticTextMayRun(expr) {
					uncertain = true
					break
				}
			}
		case *syntax.CStyleLoop:
			for _, expr := range []syntax.ArithmExpr{typed.Init, typed.Cond, typed.Post} {
				if expr != nil && simpleArithmeticTextMayRun(expr) {
					uncertain = true
					break
				}
			}
		case *syntax.BinaryTest:
			switch typed.Op {
			case syntax.TsEql, syntax.TsNeq, syntax.TsLeq, syntax.TsGeq, syntax.TsLss, syntax.TsGtr:
				if simpleArithmeticTextMayRun(typed.X) ||
					simpleArithmeticTextMayRun(typed.Y) {
					uncertain = true
				}
			}
		case *syntax.DeclClause:
			if typed.Variant != nil && (typed.Variant.Value == "export" || typed.Variant.Value == "declare" || typed.Variant.Value == "typeset") {
				for _, arg := range typed.Args {
					if arg.Name != nil {
						// Declaration options end at the first name. A later
						// -f is a name and cannot export a function.
						break
					}
					if !arg.Naked || arg.Value == nil {
						continue
					}
					option, known := simpleStaticWord(arg.Value, nil)
					if !known || strings.HasPrefix(option, "-") && strings.Contains(option, "f") {
						uncertain = true
					}
					if known && !strings.HasPrefix(option, "-") {
						break
					}
				}
			}
		case *syntax.CallExpr:
			if len(typed.Args) == 0 {
				break
			}
			syntax.Walk(typed.Args[0], func(part syntax.Node) bool {
				if _, ok := part.(*syntax.ParamExp); ok {
					uncertain = true
				}
				return true
			})
			program, args, static := simpleShellProgramArgs(typed.Args, nil)
			if !static {
				uncertain = true
				break
			}
			if simpleIndirectRunCommand(program) {
				uncertain = true
			} else if program == "let" {
				for _, arg := range args {
					if simpleArithmeticTextMayRun(arg) {
						uncertain = true
						break
					}
				}
			} else if program == "compgen" {
				for i, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if !known || strings.HasPrefix(option, "-") && strings.ContainsAny(option, "FC") {
						uncertain = true
						break
					}
					if option == "-W" && i+1 < len(args) {
						words, static := simpleStaticWord(args[i+1], nil)
						if !static || strings.ContainsAny(words, "$`") {
							uncertain = true
							break
						}
					}
				}
			} else if program == "print" {
				for _, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if known && strings.HasPrefix(option, "-") && strings.Contains(option, "P") {
						uncertain = true
						break
					}
				}
			} else if program == "printf" {
				for i, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if known && option == "-v" && i+1 < len(args) {
						name, static := simpleStaticWord(args[i+1], nil)
						if !static || strings.ContainsAny(name, "$`[") {
							uncertain = true
						}
						break
					}
				}
			} else if program == "mapfile" || program == "readarray" {
				for _, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if !known || strings.HasPrefix(option, "-") && strings.Contains(option, "C") {
						uncertain = true
						break
					}
				}
			} else if program == "export" || program == "declare" || program == "typeset" {
				for _, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if !known || strings.HasPrefix(option, "-") && strings.Contains(option, "f") {
						uncertain = true
						break
					}
				}
			}
		}
		return true
	})
	if !uncertain {
		return simpleIndirectRunFacts{}
	}
	return simpleIndirectRunFacts{uncertain: true, functions: declared}
}

func simpleIndirectRunCommand(program string) bool {
	switch program {
	case "source", ".", "eval", "trap", "alias", "unalias", "autoload", "add-zsh-hook", "emulate":
		return true
	}
	return false
}

// Arithmetic variable values can themselves be evaluated as expressions.
// A named value is therefore an unknown text runner even when its first
// assignment was literal; later assignments may change it before the read.
func simpleArithmeticTextMayRun(expr syntax.Node) bool {
	uncertain := false
	syntax.Walk(expr, func(node syntax.Node) bool {
		word, ok := node.(*syntax.Word)
		if !ok {
			return true
		}
		value, static := simpleStaticWord(word, nil)
		if !static || strings.ContainsAny(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_") {
			uncertain = true
		}
		return true
	})
	return uncertain
}

// simpleShellProgramArgs peels the literal builtin wrappers whose next word
// names the command. A modifier or option we cannot place is an unknown run,
// so callers must keep the conservative reading.
func simpleShellProgramArgs(args []*syntax.Word, vars map[string]string) (string, []*syntax.Word, bool) {
	for len(args) != 0 {
		program, static := simpleGuardStaticProgramWord(args[0], vars)
		if !static {
			return "", nil, false
		}
		switch program {
		case "command", "builtin":
			if program == "command" && len(args) > 1 {
				option, known := simpleStaticWord(args[1], nil)
				if known && (option == "-v" || option == "-V") {
					return "command-lookup", args[2:], true
				}
				if known && option == "-p" {
					args = args[2:]
					continue
				}
			}
			args = args[1:]
		case "noglob", "nocorrect", "-":
			return "", nil, false
		default:
			if strings.HasPrefix(program, "-") {
				return "", nil, false
			}
			return program, args[1:], true
		}
	}
	return "", nil, false
}
