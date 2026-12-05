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
	integerNames := map[string]bool{}
	namerefNames := map[string]bool{}
	namerefTargets := map[string]map[string]bool{}
	unboundNamerefs := map[string]bool{}
	namerefDeclAssign := map[*syntax.Assign]bool{}
	integerAssignments := []*syntax.Assign{}
	integerReads := []string{}
	parameterAssignments := []*syntax.ParamExp{}
	quotedAssignments := []struct {
		name, value string
		word        *syntax.Word
	}{}
	wordLoops := []*syntax.WordIter{}
	uncertain := false
	addNamerefTarget := func(name, target string) {
		if namerefTargets[name] == nil {
			namerefTargets[name] = map[string]bool{}
		}
		namerefTargets[name][target] = true
	}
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
			if typed.Index != nil && simpleArithmeticTextMayRun(typed.Index) {
				uncertain = true
			}
			if typed.Name != nil && typed.Value != nil {
				integerAssignments = append(integerAssignments, typed)
			}
			if typed.Name != nil && typed.Array != nil {
				integerAssignments = append(integerAssignments, typed)
			}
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
		case *syntax.ParamExp:
			if typed.Exp != nil && (typed.Exp.Op == syntax.AssignUnset ||
				typed.Exp.Op == syntax.AssignUnsetOrNull) {
				parameterAssignments = append(parameterAssignments, typed)
			}
			indexedKeys := false
			if index, ok := typed.Index.(*syntax.Word); ok {
				value, static := simpleStaticWord(index, nil)
				indexedKeys = static && (value == "@" || value == "*")
			}
			if typed.Excl && typed.Names == 0 && !indexedKeys &&
				(typed.Param == nil || typed.Param.Value != "#") {
				// ${!name} can dereference an indexed name whose subscript
				// evaluates the name's value as arithmetic shell text.
				uncertain = true
			}
			if typed.Index != nil && simpleArithmeticTextMayRun(typed.Index) ||
				typed.Slice != nil &&
					(typed.Slice.Offset != nil && simpleArithmeticTextMayRun(typed.Slice.Offset) ||
						typed.Slice.Length != nil && simpleArithmeticTextMayRun(typed.Slice.Length)) {
				uncertain = true
			}
			if typed.Exp != nil && typed.Exp.Op == syntax.OtherParamOps {
				if typed.Exp.Word == nil {
					uncertain = true
				} else {
					transform, known := simpleStaticWord(typed.Exp.Word, nil)
					if !known || transform == "P" {
						uncertain = true
					}
				}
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
		case *syntax.UnaryTest:
			if typed.Op == syntax.TsVarSet {
				if word, ok := typed.X.(*syntax.Word); ok && simpleSubscriptNameMayRun(word) {
					uncertain = true
				}
			}
		case *syntax.WordIter:
			if typed.Name != nil {
				wordLoops = append(wordLoops, typed)
			}
		case *syntax.ForClause:
			if typed.Select {
				integerReads = append(integerReads, "REPLY")
			}
		case *syntax.DeclClause:
			for _, arg := range typed.Args {
				if arg.Name != nil || !arg.Naked || arg.Value == nil {
					continue
				}
				word, static := simpleStaticWord(arg.Value, nil)
				if !static {
					uncertain = true
					continue
				}
				base, subscript, value, hasValue, ok := simpleQuotedDeclTarget(word)
				if !ok {
					// Bash skips quotes and escapes while finding the closing
					// bracket. Preserve the conservative reading when the
					// simple target parser cannot place that bracket.
					if strings.Contains(word, "[") && simpleSubscriptTextMayRun(word) {
						uncertain = true
					}
					continue
				}
				if subscript != "" && simpleSubscriptTextMayRun(subscript) {
					uncertain = true
				}
				if hasValue {
					quotedAssignments = append(quotedAssignments, struct {
						name, value string
						word        *syntax.Word
					}{base, value, arg.Value})
				}
			}
			if typed.Variant != nil && (typed.Variant.Value == "declare" ||
				typed.Variant.Value == "typeset" || typed.Variant.Value == "local") {
				integer := false
				nameref := false
				for _, arg := range typed.Args {
					if arg.Naked && arg.Value != nil {
						option, known := simpleStaticWord(arg.Value, nil)
						if known && strings.HasPrefix(option, "-") && strings.Contains(option, "i") {
							integer = true
						}
						if known && strings.HasPrefix(option, "-") && strings.Contains(option, "n") {
							nameref = true
						}
					}
					if integer && arg.Name != nil {
						integerNames[arg.Name.Value] = true
					}
					if nameref && arg.Name != nil && arg.Value != nil &&
						simpleSubscriptNameMayRun(arg.Value) {
						uncertain = true
					}
					if nameref && arg.Name != nil {
						namerefNames[arg.Name.Value] = true
						namerefDeclAssign[arg] = true
						if arg.Value == nil {
							unboundNamerefs[arg.Name.Value] = true
						} else if target, static := simpleStaticWord(arg.Value, nil); static {
							addNamerefTarget(arg.Name.Value, target)
						}
					}
					if arg.Name == nil && arg.Naked && arg.Value != nil {
						word, static := simpleStaticWord(arg.Value, nil)
						if !static {
							uncertain = true
							continue
						}
						if strings.HasPrefix(word, "-") {
							continue
						}
						name, _, value, hasValue, ok := simpleQuotedDeclTarget(word)
						if !ok {
							continue
						}
						if integer {
							integerNames[name] = true
							if hasValue && strings.ContainsAny(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$`[") {
								uncertain = true
							}
						}
						if nameref {
							namerefNames[name] = true
							if !hasValue {
								unboundNamerefs[name] = true
							} else {
								if simpleSubscriptNameMayRun(arg.Value) {
									uncertain = true
								}
								addNamerefTarget(name, value)
							}
						}
					}
				}
			}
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
					if !known {
						uncertain = true
						break
					}
					if !strings.HasPrefix(option, "-") {
						continue
					}
					flags := option[1:]
					if at := strings.IndexByte(flags, 'W'); at >= 0 {
						words := flags[at+1:]
						static := true
						if words == "" {
							if i+1 >= len(args) {
								uncertain = true
								break
							}
							words, static = simpleStaticWord(args[i+1], nil)
						}
						if !static || strings.ContainsAny(words, "$`") {
							uncertain = true
							break
						}
						flags = flags[:at]
					}
					if strings.ContainsAny(flags, "FC") {
						uncertain = true
						break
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
					if !known {
						// An expanded option can become -vNAME. A later
						// format word cannot change the target name.
						prefix := projectPOSIXWord(arg).staticPrefix
						if strings.HasPrefix(prefix, "-") || prefix == "" {
							uncertain = true
						}
						break
					}
					if option == "--" || !strings.HasPrefix(option, "-") {
						break
					}
					if strings.HasPrefix(option, "-v") {
						name := strings.TrimPrefix(option, "-v")
						static := true
						if name == "" {
							if i+1 >= len(args) {
								uncertain = true
								break
							}
							name, static = simpleStaticWord(args[i+1], nil)
						}
						if !static || strings.ContainsAny(name, "$`[") {
							uncertain = true
						}
						if static {
							integerReads = append(integerReads, name)
						}
						break
					}
				}
			} else if program == "unset" {
				for _, arg := range args {
					if simpleSubscriptNameMayRun(arg) {
						uncertain = true
						break
					}
				}
			} else if program == "read" {
				if read, parsed := ParseReadCall(typed); parsed {
					integerReads = append(integerReads, read.Names...)
					for _, arg := range read.NameWords {
						if simpleSubscriptNameMayRun(arg) {
							uncertain = true
						}
						// Bash also accepts an indexed target, which inherits
						// the array's integer flag.
						if name, static := simpleStaticWord(arg, nil); static &&
							strings.Contains(name, "[") && strings.HasSuffix(name, "]") {
							integerReads = append(integerReads, name)
						}
					}
				} else {
					uncertain = true
				}
			} else if program == "getopts" {
				integerReads = append(integerReads, "OPTARG")
				nameAt := 1
				if len(args) > 0 {
					if option, static := simpleStaticWord(args[0], nil); static && option == "--" {
						nameAt = 2
					}
				}
				if len(args) > nameAt {
					if target, static := simpleStaticWord(args[nameAt], nil); static {
						integerReads = append(integerReads, target)
					} else {
						uncertain = true
					}
				}
			} else if program == "test" || program == "[" {
				for i, arg := range args {
					option, known := simpleStaticWord(arg, nil)
					if !known {
						projection := projectPOSIXWord(arg)
						numericSpecial := simpleNumericSpecialWord(arg)
						many := false
						syntax.Walk(arg, func(node syntax.Node) bool {
							if param, ok := node.(*syntax.ParamExp); ok &&
								(param.Param != nil && param.Param.Value == "@" || unmodeledIndexLit(param.Index) == "@") {
								many = true
							}
							return true
						})
						if (projection.Quote == QuoteNone || many) && !numericSpecial {
							uncertain = true
						}
					}
					if known && option == "-v" && i+1 < len(args) &&
						simpleSubscriptNameMayRun(args[i+1]) {
						uncertain = true
						break
					}
					if !known && i+1 < len(args) && simpleSubscriptNameMayRun(args[i+1]) {
						prefix := projectPOSIXWord(arg).staticPrefix
						if prefix == "" || strings.HasPrefix(prefix, "-") {
							uncertain = true
							break
						}
					}
				}
			} else if program == "mapfile" || program == "readarray" {
				if mapfile, parsed := ParseMapfileCall(typed); parsed {
					integerReads = append(integerReads, mapfile.Array)
				} else {
					uncertain = true
				}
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
	// An assignment to a nameref without an initial target can establish a
	// target whose indexed name is evaluated as arithmetic shell text.
	for _, assign := range integerAssignments {
		if unboundNamerefs[assign.Name.Value] && assign.Value != nil {
			if simpleSubscriptNameMayRun(assign.Value) {
				uncertain = true
			}
			target, static := simpleStaticWord(assign.Value, nil)
			if !static {
				uncertain = true
			} else if simpleVariableName(target) || strings.Contains(target, "[") {
				addNamerefTarget(assign.Name.Value, target)
			}
		}
	}
	for _, target := range integerReads {
		if unboundNamerefs[target] {
			uncertain = true
		}
	}
	// A static nameref to an integer binding inherits its arithmetic text
	// evaluation on assignment and on the name-taking builtins below.
	for i := 0; i < len(namerefNames); i++ {
		for name, targets := range namerefTargets {
			for target := range targets {
				base, _, _ := strings.Cut(target, "[")
				if integerNames[name] {
					// Applying -i to a nameref changes its target's
					// attribute, so writes through either name evaluate text.
					integerNames[base] = true
				}
				if integerNames[base] {
					integerNames[name] = true
				}
			}
		}
	}
	// An integer attribute makes a plain assignment evaluate its right side
	// as arithmetic, even when the declaration is nested or appears later in
	// source order than the assignment's function body.
	if len(integerNames) != 0 {
		for _, assign := range integerAssignments {
			if !namerefDeclAssign[assign] && integerNames[assign.Name.Value] &&
				(assign.Value != nil && simpleArithmeticTextMayRun(assign.Value) ||
					assign.Array != nil && simpleArithmeticTextMayRun(assign.Array)) {
				uncertain = true
				break
			}
		}
		for _, target := range integerReads {
			base, _, _ := strings.Cut(target, "[")
			if integerNames[base] {
				uncertain = true
				break
			}
		}
		for _, expansion := range parameterAssignments {
			if expansion.Param != nil && integerNames[expansion.Param.Value] &&
				expansion.Exp.Word != nil && simpleArithmeticTextMayRun(expansion.Exp.Word) {
				uncertain = true
			}
		}
		for _, assignment := range quotedAssignments {
			if integerNames[assignment.name] &&
				strings.ContainsAny(assignment.value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$`[") {
				uncertain = true
			}
		}
		for _, loop := range wordLoops {
			if !integerNames[loop.Name.Value] {
				continue
			}
			if !loop.InPos.IsValid() {
				// Without "in", Bash assigns each positional argument to
				// the loop variable, including text not in this syntax tree.
				uncertain = true
				continue
			}
			for _, item := range loop.Items {
				if simpleArithmeticTextMayRun(item) {
					uncertain = true
					break
				}
			}
		}
	}
	for _, expansion := range parameterAssignments {
		if expansion.Param != nil && unboundNamerefs[expansion.Param.Value] &&
			expansion.Exp.Word != nil && simpleSubscriptNameMayRun(expansion.Exp.Word) {
			uncertain = true
		}
	}
	for _, assignment := range quotedAssignments {
		if unboundNamerefs[assignment.name] && simpleSubscriptNameMayRun(assignment.word) {
			uncertain = true
		}
	}
	if len(namerefNames) != 0 {
		for _, loop := range wordLoops {
			if !namerefNames[loop.Name.Value] {
				continue
			}
			if !loop.InPos.IsValid() {
				uncertain = true
				continue
			}
			for _, item := range loop.Items {
				if target, static := simpleStaticWord(item, nil); static {
					base, _, _ := strings.Cut(target, "[")
					if integerNames[base] {
						// A nameref loop rebinds its target on each iteration.
						// A later body assignment can then evaluate integer text.
						uncertain = true
					}
				}
				if simpleSubscriptNameMayRun(item) {
					uncertain = true
					break
				}
			}
		}
	}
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
		if simpleNumericSpecialWord(word) {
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

func simpleNumericSpecialWord(word *syntax.Word) bool {
	if word == nil || len(word.Parts) != 1 {
		return false
	}
	param, ok := word.Parts[0].(*syntax.ParamExp)
	return ok && param.Param != nil && len(param.Param.Value) == 1 &&
		strings.ContainsAny(param.Param.Value, "?#$!") && !param.Excl &&
		param.Exp == nil && param.Repl == nil && param.Slice == nil &&
		param.Index == nil && param.Flags == nil && param.NestedParam == nil &&
		len(param.Modifiers) == 0 && param.Names == 0
}

// A name-taking builtin can evaluate an indexed target as arithmetic. Keep
// fixed numeric subscripts precise; an expanded name or named index is
// outside the static function-run timeline.
func simpleSubscriptNameMayRun(word *syntax.Word) bool {
	value, static := simpleStaticWord(word, nil)
	if !static {
		return true
	}
	return simpleSubscriptTextMayRun(value)
}

// A quoted declaration argument is opaque to the parser. Its assignment
// separator follows the indexed name, so an '=' inside the subscript is not
// the separator. Keep the name and value separate for the shared checks.
func simpleQuotedDeclTarget(word string) (name, subscript, value string, hasValue, ok bool) {
	bracket := strings.IndexByte(word, '[')
	equal := strings.IndexByte(word, '=')
	if bracket < 0 || equal >= 0 && equal < bracket {
		name, value, hasValue = strings.Cut(word, "=")
		if hasValue {
			name = strings.TrimSuffix(name, "+")
		}
		return name, "", value, hasValue, simpleVariableName(name)
	}
	name = word[:bracket]
	if !simpleVariableName(name) {
		return "", "", "", false, false
	}
	depth := 0
	var quote byte
	for i := bracket; i < len(word); i++ {
		if word[i] == '\\' && quote != '\'' {
			i++
			continue
		}
		if quote != 0 {
			if word[i] == quote {
				quote = 0
			}
			continue
		}
		switch word[i] {
		case '\'', '"', '`':
			quote = word[i]
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				subscript = word[:i+1]
				suffix := word[i+1:]
				switch {
				case suffix == "":
					return name, subscript, "", false, true
				case strings.HasPrefix(suffix, "+="):
					return name, subscript, suffix[2:], true, true
				case strings.HasPrefix(suffix, "="):
					return name, subscript, suffix[1:], true, true
				default:
					return "", "", "", false, false
				}
			}
		}
	}
	return "", "", "", false, false
}

func simpleSubscriptTextMayRun(value string) bool {
	left := strings.IndexByte(value, '[')
	right := strings.LastIndexByte(value, ']')
	if left < 0 || right <= left {
		return false
	}
	return strings.ContainsAny(value[left+1:right], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$`")
}

// simpleShellProgramArgs peels the literal builtin wrappers whose next word
// names the command. A modifier or option we cannot place is an unknown run,
// so callers must keep the conservative reading.
func simpleShellProgramArgs(args []*syntax.Word, vars map[string]string) (string, []*syntax.Word, bool) {
	for len(args) != 0 {
		program, static := simpleGuardStaticProgramWord(args[0], vars)
		if !static && len(args[0].Parts) == 1 {
			if literal, ok := args[0].Parts[0].(*syntax.Lit); ok && literal.Value == "[" {
				program, static = "[", true
			}
		}
		if !static {
			return "", nil, false
		}
		switch program {
		case "command", "builtin":
			args = args[1:]
			for len(args) != 0 {
				option, known := simpleStaticWord(args[0], nil)
				if !known {
					return "", nil, false
				}
				if option == "--" {
					args = args[1:]
					break
				}
				if program == "command" && len(option) > 1 && strings.HasPrefix(option, "-") &&
					strings.Trim(option[1:], "pvV") == "" {
					if strings.ContainsAny(option, "vV") {
						return "command-lookup", args[1:], true
					}
					args = args[1:]
					continue
				}
				if strings.HasPrefix(option, "-") {
					return "", nil, false
				}
				break
			}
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
