// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Indexed arrays in the walk's variables (rel-1-0-10:GAP-2458). The walk
// keeps variables as name and value. An array that mapfile, readarray or
// read -a fills is kept beside them: NAME[#] holds its length and NAME[i]
// each element (simpleArrayUnknown for one the walk does not know).
// Element 0 is also NAME itself, as in bash, where $NAME is ${NAME[0]} and
// NAME=x sets element 0. No assignment, read or loop of the walk sets these
// keys, which are no variable names: any change of NAME the walk makes (an
// assignment, a value it forgets) sets NAME and NAME[0] apart, and the
// array is then not read at all (simpleArrayOf), so its elements have no
// value, as before the walk kept arrays.

const (
	simpleArrayLength  = "[#]"
	simpleArrayUnknown = "\x00"
)

func simpleArrayKey(name string, index int) string { return name + "[" + strconv.Itoa(index) + "]" }

// simpleArrayBookkeeping reports a key of an array, which is no variable.
func simpleArrayBookkeeping(key string) bool { return strings.HasSuffix(key, "]") }

// simpleAssignArray follows an array write (a=(w...), a+=(w...),
// a[N]=w) to an array the walk holds: static words without an index of their
// own set, append or replace elements. Any other write drops the array
// (simpleForgetArray). A name the walk holds no array for is left as it is.
func simpleAssignArray(vars map[string]string, assign *syntax.Assign) {
	name := assign.Name.Value
	before, held := simpleArrayOf(vars, name)
	if !held {
		simpleForgetArray(vars, name)
		return
	}
	if assign.Index != nil {
		value := ""
		known := assign.Value == nil
		if !known {
			value, known = simpleStaticWord(assign.Value, vars)
		}
		at, static := -1, false
		if word, isWord := assign.Index.(*syntax.Word); isWord && word.Lit() != "" &&
			strings.Trim(word.Lit(), "0123456789") == "" && (len(word.Lit()) == 1 || word.Lit()[0] != '0') && len(word.Lit()) <= 4 {
			at, _ = strconv.Atoi(word.Lit())
			static = true
		}
		if !known || !static || assign.Append || assign.Array != nil {
			simpleForgetArray(vars, name)
			return
		}
		elements := slices.Clone(before)
		for len(elements) <= at {
			elements = append(elements, simpleArrayUnknown)
		}
		elements[at] = value
		simpleSetArray(vars, name, elements, 0, false)
		return
	}
	var words []string
	for _, elem := range assign.Array.Elems {
		if elem == nil || elem.Index != nil || elem.Value == nil {
			simpleForgetArray(vars, name)
			return
		}
		value, known := simpleStaticWord(elem.Value, vars)
		if !known {
			simpleForgetArray(vars, name)
			return
		}
		words = append(words, value)
	}
	if assign.Append {
		words = append(slices.Clone(before), words...)
	}
	simpleSetArray(vars, name, words, 0, false)
}

// simpleForgetArray removes the bookkeeping of the array name and leaves
// NAME as it is.
func simpleForgetArray(vars map[string]string, name string) {
	if _, held := vars[name+simpleArrayLength]; !held {
		return
	}
	prefix := name + "["
	for key := range vars {
		if strings.HasPrefix(key, prefix) {
			delete(vars, key)
		}
	}
}

// simpleClearArray removes the array name, also NAME itself.
func simpleClearArray(vars map[string]string, name string) {
	prefix := name + "["
	for key := range vars {
		if strings.HasPrefix(key, prefix) {
			delete(vars, key)
		}
	}
	delete(vars, name)
}

// simpleSetArray gives the array name the elements from origin on. With
// keep the elements the array has before origin and after the new ones stay
// (mapfile -O); else the array holds only the new ones. Under keep a plain
// NAME is element 0 of the array (bash keeps it under -O 1), and an array
// the walk no longer holds (NAME changed after it was set) is forgotten,
// NAME read as element 0 as it is. An element with a glob character is
// unknown: an unquoted use of it globs.
func simpleSetArray(vars map[string]string, name string, elements []string, origin int, keep bool) {
	var before []string
	if keep {
		var held bool
		before, held = simpleArrayOf(vars, name)
		if !held {
			if _, stale := vars[name+simpleArrayLength]; stale {
				simpleForgetArray(vars, name)
				if origin == 0 && len(elements) != 0 {
					if value := elements[0]; strings.ContainsAny(value, " \t\n*?[") {
						delete(vars, name)
					} else {
						vars[name] = value
					}
				}
				return
			}
			if scalar, has := vars[name]; has {
				before = []string{scalar}
			}
		}
	}
	simpleClearArray(vars, name)
	length := max(origin+len(elements), len(before))
	if length > mapfileMaxElements {
		return
	}
	for index := range length {
		value := simpleArrayUnknown
		switch {
		case index >= origin && index < origin+len(elements):
			value = elements[index-origin]
		case index < len(before):
			value = before[index]
		}
		if strings.ContainsAny(value, "*?[\x00") {
			value = simpleArrayUnknown
		}
		vars[simpleArrayKey(name, index)] = value
		if index == 0 && value != simpleArrayUnknown {
			vars[name] = value
		}
	}
	vars[name+simpleArrayLength] = strconv.Itoa(length)
}

// simpleArrayOf returns the elements of the array name the walk holds
// (simpleArrayUnknown for an unknown one); ok is false for a name the walk
// holds no array for, also one whose NAME changed after the array was set.
func simpleArrayOf(vars map[string]string, name string) (elements []string, ok bool) {
	count, held := vars[name+simpleArrayLength]
	if !held {
		return nil, false
	}
	length, err := strconv.Atoi(count)
	if err != nil || length < 0 || length > mapfileMaxElements {
		return nil, false
	}
	first, hasFirst := vars[simpleArrayKey(name, 0)]
	scalar, hasScalar := vars[name]
	if length != 0 && (first == simpleArrayUnknown) == hasScalar || hasScalar && first != scalar || length == 0 && hasScalar || !hasFirst && length != 0 {
		return nil, false
	}
	elements = make([]string, length)
	for index := range length {
		value, known := vars[simpleArrayKey(name, index)]
		if !known {
			value = simpleArrayUnknown
		}
		elements[index] = value
	}
	return elements, true
}

// simpleArrayElement returns the element an index of the array name
// expands to: a number, a negative number from the end, or @ and * of an
// array of one element. ok is false for an element the walk does not know.
func simpleArrayElement(vars map[string]string, name string, index syntax.ArithmExpr) (string, bool) {
	elements, held := simpleArrayOf(vars, name)
	if !held {
		// NAME is element 0 of its array in bash, whatever else it holds:
		// ${u[0]} of a variable the walk knows is its value.
		if word, isWord := index.(*syntax.Word); isWord && word.Lit() == "0" {
			if value, known := vars[name]; known {
				return value, true
			}
		}
		return "", false
	}
	number := func(word *syntax.Word) (int, bool) {
		lit := word.Lit()
		if lit == "" || strings.Trim(lit, "0123456789") != "" || len(lit) > 1 && lit[0] == '0' || len(lit) > 4 {
			return 0, false
		}
		n, err := strconv.Atoi(lit)
		return n, err == nil
	}
	var at int
	switch typed := index.(type) {
	case *syntax.Word:
		switch typed.Lit() {
		case "@", "*":
			if len(elements) != 1 {
				return "", false
			}
			at = 0
		default:
			n, ok := number(typed)
			if !ok {
				return "", false
			}
			at = n
		}
	case *syntax.UnaryArithm:
		word, isWord := typed.X.(*syntax.Word)
		if typed.Op != syntax.Minus || typed.Post || !isWord {
			return "", false
		}
		n, ok := number(word)
		if !ok || n == 0 {
			return "", false
		}
		at = len(elements) - n
	default:
		return "", false
	}
	if at < 0 {
		return "", false
	}
	if at >= len(elements) {
		// An index past the end expands to nothing.
		return "", true
	}
	if elements[at] == simpleArrayUnknown {
		return "", false
	}
	return elements[at], true
}

// simpleArrayWord returns word with each element expansion of an array the
// walk holds (${a[1]}, "${a[-1]}", ${a[@]} of one element, also with a
// default) spelled as the expansion of a variable that holds that element,
// and vars with those variables. ok is false when an indexed expansion
// names an element the walk does not know, or stands where this does not
// rewrite it (inside another expansion's word).
func simpleArrayWord(word *syntax.Word, vars map[string]string) (*syntax.Word, map[string]string, bool) {
	var extra map[string]string
	var rewrite func(parts []syntax.WordPart) ([]syntax.WordPart, bool)
	rewrite = func(parts []syntax.WordPart) ([]syntax.WordPart, bool) {
		out := make([]syntax.WordPart, len(parts))
		for at, part := range parts {
			switch typed := part.(type) {
			case *syntax.ParamExp:
				if typed.Index == nil {
					out[at] = typed
					continue
				}
				if typed.Param == nil || typed.Excl || typed.Length || typed.Width || typed.Slice != nil ||
					typed.Repl != nil || typed.Names != 0 || typed.Flags != nil || typed.NestedParam != nil ||
					len(typed.Modifiers) != 0 {
					return nil, false
				}
				value, known := simpleArrayElement(vars, typed.Param.Value, typed.Index)
				if !known {
					return nil, false
				}
				if extra == nil {
					extra = map[string]string{}
				}
				name := "DCARRAYELEMENT" + strconv.Itoa(len(extra))
				extra[name] = value
				copied := *typed
				copied.Param = &syntax.Lit{ValuePos: typed.Param.ValuePos, ValueEnd: typed.Param.ValueEnd, Value: name}
				copied.Index = nil
				copied.Short = false
				out[at] = &copied
			case *syntax.DblQuoted:
				inner, ok := rewrite(typed.Parts)
				if !ok {
					return nil, false
				}
				copied := *typed
				copied.Parts = inner
				out[at] = &copied
			default:
				out[at] = part
			}
		}
		return out, true
	}
	parts, ok := rewrite(word.Parts)
	if !ok {
		return nil, nil, false
	}
	merged := maps.Clone(vars)
	if merged == nil {
		merged = map[string]string{}
	}
	maps.Copy(merged, extra)
	return &syntax.Word{Parts: parts}, merged, true
}

// simpleForgetWrittenArrays forgets each array the walk holds that stmt, a
// statement the walk does not follow as a read or an assignment, may write:
// a builtin that binds names (read, mapfile, printf -v, unset, declare and
// the others) when a word of it spells the array name, every array when
// such a word is one the walk cannot read, and every array for a command
// word it cannot read or one that runs code (eval, source). The elements it
// held, and NAME, would else stay certain after the write.
func simpleForgetWrittenArrays(vars map[string]string, stmt *syntax.Stmt) {
	var held []string
	for key := range vars {
		if name, isLength := strings.CutSuffix(key, simpleArrayLength); isLength {
			held = append(held, name)
		}
	}
	if len(held) == 0 {
		return
	}
	forget := func(text string, known bool) {
		for _, name := range held {
			if !known || simpleSpellsIdentifier(text, name) {
				// A write of an element may be one of element 0, which is
				// NAME: the name is unknown as a whole.
				simpleClearArray(vars, name)
			}
		}
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(cmd.Args) == 0 {
			return
		}
		program, known := simpleStaticWord(cmd.Args[0], nil)
		if !known {
			forget("", false)
			return
		}
		words := cmd.Args[1:]
		switch program {
		case "eval", "source", ".", "builtin", "command", "exec", "trap":
			forget("", false)
			return
		case "printf":
			// printf writes only with -v: the name is the next word, or
			// attached to the option.
			// An option word the walk cannot read may be -v.
			var names []*syntax.Word
			for index, word := range words {
				text, known := simpleStaticWord(word, nil)
				if !known {
					names = append(names, word)
					break
				}
				if text == "--" || !strings.HasPrefix(text, "-") {
					break
				}
				if text == "-v" && index+1 < len(words) {
					names = append(names, words[index+1])
				} else if strings.HasPrefix(text, "-v") {
					names = append(names, word)
				}
			}
			words = names
		case "read", "mapfile", "readarray", "unset", "getopts", "let", "wait",
			"declare", "typeset", "local", "export", "readonly", "set":
		default:
			return
		}
		for _, word := range words {
			forget(simpleStaticWord(word, nil))
		}
	case *syntax.DeclClause:
		local := cmd.Variant != nil && cmd.Variant.Value == "local"
		for _, assign := range cmd.Args {
			switch {
			case assign.Name != nil && assign.Naked && assign.Index == nil && !local:
				// declare -r u, export u: an attribute, the value stays.
			case assign.Name != nil:
				forget(assign.Name.Value, true)
			case assign.Value != nil:
				forget(simpleStaticWord(assign.Value, nil))
			}
		}
	}
}

// simpleSpellsIdentifier reports text with name as a name of its own: not
// inside a longer name.
func simpleSpellsIdentifier(text, name string) bool {
	identifier := func(char byte) bool {
		return char == '_' || char >= '0' && char <= '9' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
	}
	for from := 0; ; {
		index := strings.Index(text[from:], name)
		if index < 0 {
			return false
		}
		start, end := from+index, from+index+len(name)
		if (start == 0 || !identifier(text[start-1])) && (end == len(text) || !identifier(text[end])) {
			return true
		}
		from = end
	}
}
