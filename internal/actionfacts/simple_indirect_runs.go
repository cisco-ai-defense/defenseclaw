// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// simpleIndirectFunctionRuns marks functions whose run time cannot be placed
// at a literal call site. Hooks, traps, eval, callbacks and unresolved command
// words can run a function after the statement that mentions it.
func simpleIndirectFunctionRuns(file *syntax.File) map[string]bool {
	declared := map[string]bool{}
	var assigns []*syntax.Assign
	var calls []*syntax.CallExpr
	syntax.Walk(file, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.FuncDecl:
			if typed.Name != nil {
				declared[typed.Name.Value] = true
			}
		case *syntax.Assign:
			assigns = append(assigns, typed)
		case *syntax.CallExpr:
			if len(typed.Args) != 0 {
				calls = append(calls, typed)
			}
		}
		return true
	})
	if len(declared) == 0 {
		return nil
	}
	indirect, reachable := map[string]bool{}, map[string]bool{}
	for name := range declared {
		if name == "command_not_found_handle" || strings.HasPrefix(name, "TRAP") ||
			name == "precmd" || name == "preexec" || name == "chpwd" || name == "zshexit" || name == "periodic" {
			indirect[name], reachable[name] = true, true
		}
	}
	children := map[string][]string{}
	for _, call := range calls {
		name, static := simpleStaticWord(call.Args[0], nil)
		if !static || !declared[name] {
			continue
		}
		if parent := simpleEnclosingTopLevelFunction(file, int(call.Pos().Offset())); parent != "" {
			children[parent] = append(children[parent], name)
		} else {
			reachable[name] = true
		}
	}
	propagate := func() {
		for range len(declared) {
			changed := false
			for parent, names := range children {
				if !reachable[parent] {
					continue
				}
				for _, name := range names {
					if !reachable[name] {
						reachable[name], changed = true, true
					}
				}
			}
			if !changed {
				break
			}
		}
	}
	propagate()
	mark := func(name string) {
		if declared[name] {
			indirect[name], reachable[name] = true, true
		}
	}
	all := func() {
		for name := range declared {
			mark(name)
		}
	}
	readCode := func(code string) {
		body, ok := shellparse.Parse(code)
		if !ok {
			all()
			return
		}
		syntax.Walk(body, func(node syntax.Node) bool {
			call, isCall := node.(*syntax.CallExpr)
			if !isCall || len(call.Args) == 0 {
				return true
			}
			name, static := simpleStaticWord(call.Args[0], nil)
			if !static {
				all()
			} else {
				mark(name)
			}
			return true
		})
	}
	// Newly discovered indirect functions can themselves contain an eval or
	// callback. Iterate no more than the number of declared functions.
	for pass := 0; pass <= len(declared); pass++ {
		before := len(reachable)
		literals, ambiguous := map[string]string{}, map[string]bool{}
		for _, assign := range assigns {
			if assign.Name == nil {
				continue
			}
			if parent := simpleEnclosingTopLevelFunction(file, int(assign.Pos().Offset())); parent != "" && !reachable[parent] {
				continue
			}
			value, known := "", false
			if assign.Value != nil && assign.Index == nil && assign.Array == nil && !assign.Append {
				value, known = simpleStaticWord(assign.Value, nil)
			}
			if prior, seen := literals[assign.Name.Value]; !known || seen && prior != value {
				ambiguous[assign.Name.Value] = true
			}
			literals[assign.Name.Value] = value
		}
		for _, call := range calls {
			if parent := simpleEnclosingTopLevelFunction(file, int(call.Pos().Offset())); parent != "" && !reachable[parent] {
				continue
			}
			program, static := simpleStaticWord(call.Args[0], nil)
			if !static {
				if len(call.Args[0].Parts) == 1 {
					if exp, ok := call.Args[0].Parts[0].(*syntax.ParamExp); ok && exp.Param != nil && !ambiguous[exp.Param.Value] {
						if name := literals[exp.Param.Value]; name != "" {
							mark(name)
							continue
						}
					}
				}
				all()
				continue
			}
			switch program {
			case "source", ".":
				all()
			case "eval":
				words, known := []string{}, true
				for _, arg := range call.Args[1:] {
					word, static := simpleStaticWord(arg, nil)
					if !static {
						known = false
						break
					}
					words = append(words, word)
				}
				if known {
					readCode(strings.Join(words, " "))
				} else {
					all()
				}
			case "trap":
				action := 1
				if len(call.Args) > action {
					option, known := simpleStaticWord(call.Args[action], nil)
					if !known {
						all()
						continue
					}
					if option == "--" {
						action++
					} else if option == "-p" || option == "-l" {
						continue
					}
				}
				if len(call.Args) > action {
					word, known := simpleStaticWord(call.Args[action], nil)
					if known {
						readCode(word)
					} else {
						all()
					}
				}
			case "mapfile", "readarray":
				for i, arg := range call.Args[1:] {
					option, known := simpleStaticWord(arg, nil)
					if !known {
						all()
						break
					}
					if option == "-C" {
						if i+2 < len(call.Args) {
							callback, static := simpleStaticWord(call.Args[i+2], nil)
							if static {
								readCode(callback)
							} else {
								all()
							}
						} else {
							all()
						}
					}
				}
			}
		}
		propagate()
		if len(reachable) == before {
			break
		}
		if pass == len(declared) {
			all()
		}
	}
	return indirect
}
