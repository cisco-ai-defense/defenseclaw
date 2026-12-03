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
func simpleIndirectFunctionRuns(file *syntax.File) map[string]bool {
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
				typed.Name.Value == "functions" || typed.Name.Value == "aliases") {
				uncertain = true
			}
		case *syntax.DeclClause:
			if typed.Variant != nil && (typed.Variant.Value == "export" || typed.Variant.Value == "declare" || typed.Variant.Value == "typeset") {
				for _, arg := range typed.Args {
					if !arg.Naked || arg.Value == nil {
						continue
					}
					option, known := simpleStaticWord(arg.Value, nil)
					if !known || strings.HasPrefix(option, "-") && strings.Contains(option, "f") {
						uncertain = true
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
			program, static := simpleStaticWord(typed.Args[0], nil)
			if !static {
				uncertain = true
				break
			}
			if program == "command" || program == "builtin" {
				if len(typed.Args) < 2 {
					uncertain = true
					break
				}
				wrapped, known := simpleStaticWord(typed.Args[1], nil)
				if known && strings.HasPrefix(wrapped, "-") {
					// Options and terminators can move the executable word.
					uncertain = true
					break
				}
				if !known || simpleIndirectRunCommand(wrapped) || wrapped == "mapfile" || wrapped == "readarray" {
					uncertain = true
				}
				break
			}
			if simpleIndirectRunCommand(program) {
				uncertain = true
			} else if program == "mapfile" || program == "readarray" {
				for _, arg := range typed.Args[1:] {
					option, known := simpleStaticWord(arg, nil)
					if !known || strings.HasPrefix(option, "-") && strings.Contains(option, "C") {
						uncertain = true
						break
					}
				}
			} else if program == "export" || program == "declare" || program == "typeset" {
				for _, arg := range typed.Args[1:] {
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
	if !uncertain || len(declared) == 0 {
		return nil
	}
	return declared
}

func simpleIndirectRunCommand(program string) bool {
	switch program {
	case "source", ".", "eval", "trap", "alias", "unalias":
		return true
	}
	return false
}
