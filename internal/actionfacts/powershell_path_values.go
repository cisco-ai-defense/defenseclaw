// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"unicode/utf16"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pwshparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// PowerShellPathValueText returns command with each argument whose value is a
// path PowerShell computes from known parts written out as a string literal,
// and whether it wrote any. The PowerShell reader reads a parenthesized or
// member-access argument as words split at blanks: Set-Content -Path
// (Join-Path $HOME x) had the path operand "(Join-Path", so a write the same
// call spelled $HOME\x proves was read as a write to an unknown file
// (rel-1-0-10:GAP-2437, rel-1-0-6:GAP-0462). The values come from
// PowerShell's own parser (internal/pwshparse): string constants of every
// quote kind (here-strings too), the home variables, + of two values,
// Join-Path, Get-Item, Resolve-Path and Convert-Path of a value with the
// item's FullName, Path or ProviderPath, and the variables the script's own
// straight-line statements assign one of those to. A value that holds
// anything else is not written out, and the argument keeps its reading.
//
// The caller judges the written-out text as one more reading of the call and
// keeps only what it proves (the gateway's path value twin), so the reading
// of the call as sent stays the floor.
func PowerShellPathValueText(command string) (string, bool) {
	if command == "" || len(command) > maxCommandBytes || shellparse.PastReadingBounds(command) ||
		!powerShellPathValueCandidate(command) {
		return "", false
	}
	result := pwshparse.ParseTreeOrDecline(command)
	if result == nil || result.Root == nil || result.Unsupported || len(result.Errors) != 0 {
		return "", false
	}
	units := utf16.Encode([]rune(command))
	e := powerShellPathEvaluator{bound: map[string]powerShellPathValue{}, units: units}
	for _, block := range result.Root.Kids {
		if block == nil || block.Type != "NamedBlockAst" {
			e.walk(block, false)
			continue
		}
		for _, statement := range block.Kids {
			e.statement(statement)
		}
	}
	if len(e.edits) == 0 {
		return "", false
	}
	var out []uint16
	at := 0
	for _, edit := range e.edits {
		if edit.start < at || edit.end > len(units) || edit.start > edit.end {
			return "", false
		}
		out = append(out, units[at:edit.start]...)
		out = append(out, utf16.Encode([]rune(edit.text))...)
		at = edit.end
	}
	out = append(out, units[at:]...)
	return string(utf16.Decode(out)), true
}

// powerShellPathValueCandidate reports text that names one of the forms the
// evaluator reads, so an ordinary call is not parsed a second time.
func powerShellPathValueCandidate(command string) bool {
	lower := strings.ToLower(command)
	for _, form := range []string{"join-path", "get-item", "resolve-path", "convert-path", "rvpa", "cvpa", ".fullname", "@'", `@"`} {
		if strings.Contains(lower, form) {
			return true
		}
	}
	if strings.Contains(lower, "gi ") || strings.Contains(lower, "gi(") {
		return true
	}
	// + of a home variable and a string: ($HOME + '\.ssh\authorized_keys'),
	// or a variable bound to it.
	return strings.Contains(lower, "+") && (strings.Contains(lower, "$home") || strings.Contains(lower, "$env:userprofile"))
}

// powerShellPathValue is a path value: its PowerShell text, whether that text
// names a home variable (written out in double quotes), and the kind of
// object PowerShell holds (a string, a file system item or a PathInfo).
type powerShellPathValue struct {
	text   string
	expand bool
	kind   powerShellPathKind
}

type powerShellPathKind int

const (
	powerShellPathString powerShellPathKind = iota
	powerShellPathItem
	powerShellPathInfo
)

type powerShellPathEdit struct {
	start, end int
	text       string
}

type powerShellPathEvaluator struct {
	bound map[string]powerShellPathValue
	edits []powerShellPathEdit
	units []uint16
}

// statement reads one top-level statement: an assignment of a path value
// binds its variable for the statements after it; any other assignment, and
// any statement that is not a pipeline or an assignment (a branch, a loop, a
// function), forgets every binding, since what runs after it is not known.
func (e *powerShellPathEvaluator) statement(statement *pwshparse.Node) {
	if statement == nil {
		return
	}
	switch statement.Type {
	case "AssignmentStatementAst":
		name, simple := powerShellAssignedVariable(statement)
		if !simple {
			clear(e.bound)
			e.walk(statement, false)
			return
		}
		if statement.Prop("Operator") == "Equals" && len(statement.Kids) == 2 {
			if value, ok := e.rightHandSide(statement.Kids[1]); ok {
				e.bound[name] = value
				return
			}
		}
		delete(e.bound, name)
		if len(statement.Kids) == 2 {
			e.walk(statement.Kids[1], true)
		}
		return
	case "PipelineAst":
		e.walk(statement, true)
		if e.mayRebind(statement) {
			clear(e.bound)
		}
	default:
		clear(e.bound)
		e.walk(statement, false)
	}
}

// mayRebind reports a statement that may change a
// variable without an assignment (Set-Variable, New-Variable, a [ref]).
func (e *powerShellPathEvaluator) mayRebind(statement *pwshparse.Node) bool {
	if statement.Start < 0 || statement.End > len(e.units) || statement.Start > statement.End {
		return true
	}
	lower := strings.ToLower(string(utf16.Decode(e.units[statement.Start:statement.End])))
	return strings.Contains(lower, "variable") || strings.Contains(lower, "[ref]") || strings.Contains(lower, "sv ") ||
		strings.Contains(lower, "nv ")
}

func powerShellAssignedVariable(statement *pwshparse.Node) (string, bool) {
	if len(statement.Kids) == 0 || statement.Kids[0] == nil || statement.Kids[0].Type != "VariableExpressionAst" {
		return "", false
	}
	name := strings.ToLower(statement.Kids[0].Prop("VariablePath"))
	if name == "" || strings.ContainsRune(name, ':') || powerShellHomeVariable(name) != "" {
		return "", false
	}
	return name, true
}

func (e *powerShellPathEvaluator) rightHandSide(node *pwshparse.Node) (powerShellPathValue, bool) {
	if node == nil {
		return powerShellPathValue{}, false
	}
	switch node.Type {
	case "CommandExpressionAst":
		if len(node.Kids) == 1 {
			return e.value(node.Kids[0], true)
		}
	case "PipelineAst":
		return e.pipeline(node, true)
	}
	return powerShellPathValue{}, false
}

// walk finds the commands under node and writes out each argument whose
// value is known. bound says whether the variables bound by earlier
// statements hold there: not inside a script block, which may run later.
func (e *powerShellPathEvaluator) walk(node *pwshparse.Node, bound bool) {
	if node == nil {
		return
	}
	switch node.Type {
	case "ScriptBlockExpressionAst", "ScriptBlockAst":
		bound = false
	case "CommandAst":
		for index, argument := range node.Kids {
			if index == 0 || argument == nil {
				e.walk(argument, bound)
				continue
			}
			if argument.Type == "CommandParameterAst" {
				for _, value := range argument.Kids {
					if value != nil && !e.writeOut(value, bound) {
						e.walk(value, bound)
					}
				}
				continue
			}
			if !e.writeOut(argument, bound) {
				e.walk(argument, bound)
			}
		}
		return
	}
	for _, kid := range node.Kids {
		e.walk(kid, bound)
	}
}

// writeOut records the literal of an argument whose value is known and that
// the reader does not already read as one word.
func (e *powerShellPathEvaluator) writeOut(argument *pwshparse.Node, bound bool) bool {
	switch argument.Type {
	case "ParenExpressionAst", "SubExpressionAst", "MemberExpressionAst":
	case "VariableExpressionAst":
		if !bound {
			return false
		}
		if _, ok := e.bound[strings.ToLower(argument.Prop("VariablePath"))]; !ok {
			return false
		}
	default:
		return false
	}
	// An item or PathInfo passed as an argument binds as its path.
	value, ok := e.value(argument, bound)
	if !ok {
		return false
	}
	literal, ok := powerShellPathLiteral(value)
	if !ok {
		return false
	}
	e.edits = append(e.edits, powerShellPathEdit{start: argument.Start, end: argument.End, text: literal})
	return true
}

// powerShellPathLiteral spells value as a PowerShell string the reader reads
// as one word: double quotes when it names a home variable, else single
// quotes (managed.PowerShellLiteral, which doubles the typographic single
// quotes too). A value that cannot be spelled so is not written out.
func powerShellPathLiteral(value powerShellPathValue) (string, bool) {
	if value.text == "" || strings.ContainsAny(value.text, "`\r\n\x00") {
		return "", false
	}
	if value.expand {
		// PowerShell ends a double-quoted string at a typographic double
		// quote too.
		if strings.ContainsAny(value.text, powerShellDoubleQuotes) {
			return "", false
		}
		return `"` + value.text + `"`, true
	}
	if strings.ContainsRune(value.text, '$') {
		return "", false
	}
	return managed.PowerShellLiteral(value.text), true
}

func (e *powerShellPathEvaluator) value(node *pwshparse.Node, bound bool) (powerShellPathValue, bool) {
	if node == nil {
		return powerShellPathValue{}, false
	}
	switch node.Type {
	case "StringConstantExpressionAst":
		if node.Str == "" || strings.ContainsAny(node.Str, "$`\"") {
			return powerShellPathValue{}, false
		}
		return powerShellPathValue{text: node.Str}, true
	case "ExpandableStringExpressionAst":
		for _, kid := range node.Kids {
			if kid == nil || kid.Type != "VariableExpressionAst" || powerShellHomeVariable(kid.Prop("VariablePath")) == "" {
				return powerShellPathValue{}, false
			}
		}
		if strings.Contains(node.Str, "$(") || strings.ContainsAny(node.Str, "`\"") {
			return powerShellPathValue{}, false
		}
		return powerShellPathValue{text: node.Str, expand: len(node.Kids) != 0}, true
	case "VariableExpressionAst":
		name := node.Prop("VariablePath")
		if home := powerShellHomeVariable(name); home != "" {
			return powerShellPathValue{text: home, expand: true}, true
		}
		if bound {
			value, ok := e.bound[strings.ToLower(name)]
			return value, ok
		}
	case "ParenExpressionAst":
		if len(node.Kids) == 1 {
			return e.statementValue(node.Kids[0], bound)
		}
	case "SubExpressionAst":
		if len(node.Kids) == 1 && node.Kids[0] != nil && node.Kids[0].Type == "StatementBlockAst" && len(node.Kids[0].Kids) == 1 {
			return e.statementValue(node.Kids[0].Kids[0], bound)
		}
	case "BinaryExpressionAst":
		if node.Prop("Operator") != "Plus" || len(node.Kids) != 2 {
			return powerShellPathValue{}, false
		}
		left, ok := e.value(node.Kids[0], bound)
		if !ok || left.kind != powerShellPathString {
			return powerShellPathValue{}, false
		}
		right, ok := e.value(node.Kids[1], bound)
		if !ok || right.kind != powerShellPathString {
			return powerShellPathValue{}, false
		}
		// "$HOME" + '_bak' is not written "$HOME_bak": that names another
		// variable.
		if left.expand && powerShellEndsInHomeVariable(left.text) && powerShellVariableNameStart(right.text) {
			return powerShellPathValue{}, false
		}
		return powerShellPathValue{text: left.text + right.text, expand: left.expand || right.expand}, true
	case "MemberExpressionAst":
		if node.Prop("Static") == "true" || len(node.Kids) != 2 || node.Kids[1] == nil ||
			node.Kids[1].Type != "StringConstantExpressionAst" {
			return powerShellPathValue{}, false
		}
		target, ok := e.value(node.Kids[0], bound)
		if !ok {
			return powerShellPathValue{}, false
		}
		member := strings.ToLower(node.Kids[1].Str)
		if target.kind == powerShellPathItem && member == "fullname" ||
			target.kind == powerShellPathInfo && (member == "path" || member == "providerpath") {
			return powerShellPathValue{text: target.text, expand: target.expand}, true
		}
	}
	return powerShellPathValue{}, false
}

func (e *powerShellPathEvaluator) statementValue(statement *pwshparse.Node, bound bool) (powerShellPathValue, bool) {
	if statement == nil {
		return powerShellPathValue{}, false
	}
	switch statement.Type {
	case "PipelineAst":
		return e.pipeline(statement, bound)
	case "CommandExpressionAst":
		if len(statement.Kids) == 1 {
			return e.value(statement.Kids[0], bound)
		}
	}
	return e.value(statement, bound)
}

// pipeline reads a pipeline of one command, with no redirection, that is
// Join-Path, Get-Item, Resolve-Path or Convert-Path of known values.
func (e *powerShellPathEvaluator) pipeline(pipeline *pwshparse.Node, bound bool) (powerShellPathValue, bool) {
	if len(pipeline.Kids) != 1 || pipeline.Kids[0] == nil {
		return powerShellPathValue{}, false
	}
	command := pipeline.Kids[0]
	if command.Type == "CommandExpressionAst" {
		if len(command.Kids) == 1 {
			return e.value(command.Kids[0], bound)
		}
		return powerShellPathValue{}, false
	}
	if command.Type != "CommandAst" || command.Prop("InvocationOperator") != "Unknown" || len(command.Kids) < 2 ||
		command.Kids[0] == nil || command.Kids[0].Type != "StringConstantExpressionAst" ||
		command.Kids[0].Prop("StringConstantType") != "BareWord" {
		return powerShellPathValue{}, false
	}
	var names []string
	var kind powerShellPathKind
	join := false
	switch strings.ToLower(command.Kids[0].Str) {
	case "join-path":
		names, join = []string{"path", "childpath", "additionalchildpath", "resolve"}, true
	case "get-item", "gi":
		names, kind = []string{"path", "literalpath", "force"}, powerShellPathItem
	case "resolve-path", "rvpa":
		names, kind = []string{"path", "literalpath"}, powerShellPathInfo
	case "convert-path", "cvpa":
		names = []string{"path", "literalpath"}
	default:
		return powerShellPathValue{}, false
	}
	var parts []powerShellPathValue
	pending := ""
	for _, argument := range command.Kids[1:] {
		if argument == nil {
			return powerShellPathValue{}, false
		}
		if argument.Type == "CommandParameterAst" {
			if pending != "" {
				return powerShellPathValue{}, false
			}
			name, ok := powerShellParameterName(argument.Prop("ParameterName"), names)
			if !ok {
				return powerShellPathValue{}, false
			}
			switch {
			case name == "resolve" || name == "force":
				if len(argument.Kids) != 0 && argument.Kids[0] != nil {
					return powerShellPathValue{}, false
				}
			case len(argument.Kids) != 0 && argument.Kids[0] != nil:
				value, ok := e.value(argument.Kids[0], bound)
				if !ok || !powerShellPathPosition(name, len(parts)) {
					return powerShellPathValue{}, false
				}
				parts = append(parts, value)
			default:
				pending = name
			}
			continue
		}
		if pending != "" && !powerShellPathPosition(pending, len(parts)) {
			return powerShellPathValue{}, false
		}
		pending = ""
		value, ok := e.value(argument, bound)
		if !ok || value.kind != powerShellPathString {
			return powerShellPathValue{}, false
		}
		parts = append(parts, value)
	}
	if pending != "" || len(parts) == 0 || !join && len(parts) != 1 {
		return powerShellPathValue{}, false
	}
	joined := parts[0]
	for _, part := range parts[1:] {
		joined.text = strings.TrimRight(joined.text, `/\`) + "/" + strings.TrimLeft(part.text, `/\`)
		joined.expand = joined.expand || part.expand
	}
	joined.kind = kind
	return joined, true
}

// powerShellPathPosition reports a named value that stands where the
// positional values put it: the evaluator keeps the parts in order.
func powerShellPathPosition(name string, index int) bool {
	switch name {
	case "path", "literalpath":
		return index == 0
	case "childpath":
		return index == 1
	case "additionalchildpath":
		return index >= 2
	}
	return false
}

// powerShellParameterName is the parameter of names that written matches,
// as PowerShell binds it: the whole name, or a prefix that only one of the
// names starts with.
func powerShellParameterName(written string, names []string) (string, bool) {
	written = strings.ToLower(written)
	match := ""
	for _, name := range names {
		if name == written {
			return name, true
		}
		if written != "" && strings.HasPrefix(name, written) {
			if match != "" {
				return "", false
			}
			match = name
		}
	}
	if written == "lp" || written == "pspath" {
		for _, name := range names {
			if name == "literalpath" {
				return name, true
			}
		}
	}
	return match, match != ""
}

// powerShellDoubleQuotes are the characters PowerShell reads as a double
// quote: the ASCII one and the typographic ones.
const powerShellDoubleQuotes = "\"\u201c\u201d\u201e"

// powerShellEndsInHomeVariable reports text that ends in a home variable as
// powerShellHomeVariable spells it.
func powerShellEndsInHomeVariable(text string) bool {
	lower := strings.ToLower(text)
	return strings.HasSuffix(lower, "$home") || strings.HasSuffix(lower, "$env:userprofile")
}

// powerShellVariableNameStart reports text whose first character would go on
// a variable name written before it.
func powerShellVariableNameStart(text string) bool {
	if text == "" {
		return false
	}
	c := text[0]
	return c == '_' || c == '?' || c == ':' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// powerShellHomeVariable is the spelling of a variable that names the user
// home, as the PowerShell reader reads it, or "".
func powerShellHomeVariable(name string) string {
	switch strings.ToLower(name) {
	case "home":
		return "$HOME"
	case "env:userprofile":
		return "$env:USERPROFILE"
	}
	return ""
}
