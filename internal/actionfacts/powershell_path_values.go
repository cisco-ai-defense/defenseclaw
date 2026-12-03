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
	return powerShellPathValueTextOf(command)
}

// powerShellPathValueTextOf is PowerShellPathValueText without its bounds and
// prefilter: the evaluator itself.
func powerShellPathValueTextOf(command string) (string, bool) {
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

// powerShellPathValueCandidate reports text the evaluator may change, so an
// ordinary call is not parsed a second time. It is the evaluator's write-out
// gate (writeOutValue), not a list of the forms it reads, so it can never be
// narrower than the evaluator: an argument is written out only when it is a
// parenthesized expression, a subexpression or a method argument, which hold
// "(", or a variable an earlier "=" assignment bound; a member access is
// written out only as the FullName or Path of an item or PathInfo, which only
// a parenthesized pipeline or a bound variable holds. A list of forms drifted
// from the evaluator: (${HOME} + x) and ('C:\Users\alice' + x) were read by the
// evaluator but never reached it. TestPowerShellPathValueCandidateCoversTheEvaluator
// holds the two together.
func powerShellPathValueCandidate(command string) bool {
	return strings.ContainsAny(command, powerShellPathValueMarks)
}

// powerShellPathValueMarks are the characters one of which every text the
// evaluator changes holds (powerShellPathValueCandidate). PowerShell reads
// no other character as a parenthesis or an assignment.
const powerShellPathValueMarks = "(="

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
	case "InvokeMemberExpressionAst":
		// A method call takes its arguments as values:
		// [IO.File]::AppendAllText($HOME + '\.ssh\authorized_keys', 'x') writes the
		// file the "$HOME\.ssh\authorized_keys" spelling names. Kids 0 and 1
		// are the target and the member name.
		for index, kid := range node.Kids {
			if kid == nil {
				continue
			}
			if index < 2 || !e.writeOutValue(kid, bound, true) {
				e.walk(kid, bound)
			}
		}
		return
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

// writeOut records the literal of a command argument whose value is known
// and that the reader does not already read as one word.
func (e *powerShellPathEvaluator) writeOut(argument *pwshparse.Node, bound bool) bool {
	return e.writeOutValue(argument, bound, false)
}

// writeOutValue is writeOut; method says argument is a method argument, where
// an operator expression ($HOME + x, '{0}x' -f $HOME) is one value too.
// Every node it writes out holds "(" in the text or is a variable bound by
// "=" (powerShellPathValueCandidate).
func (e *powerShellPathEvaluator) writeOutValue(argument *pwshparse.Node, bound, method bool) bool {
	switch argument.Type {
	case "ParenExpressionAst", "SubExpressionAst", "MemberExpressionAst":
	case "BinaryExpressionAst":
		if !method {
			return false
		}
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
		if len(node.Kids) != 2 {
			return powerShellPathValue{}, false
		}
		switch node.Prop("Operator") {
		case "Plus":
			// $env:HOMEDRIVE + $env:HOMEPATH is the home.
			if powerShellVariableNamed(node.Kids[0], "env:homedrive") && powerShellVariableNamed(node.Kids[1], "env:homepath") {
				return powerShellPathValue{text: "$HOME", expand: true}, true
			}
			left, ok := e.value(node.Kids[0], bound)
			if !ok || left.kind != powerShellPathString {
				return powerShellPathValue{}, false
			}
			right, ok := e.value(node.Kids[1], bound)
			if !ok || right.kind != powerShellPathString {
				return powerShellPathValue{}, false
			}
			return powerShellConcat(left, right)
		case "Format":
			return e.format(node.Kids[0], node.Kids[1], bound)
		}
	case "InvokeMemberExpressionAst":
		if powerShellUserProfileFolder(node) {
			return powerShellPathValue{text: "$HOME", expand: true}, true
		}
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

// powerShellConcat is the string left + right. "$HOME" + '_bak' is not
// written "$HOME_bak": that names another variable.
func powerShellConcat(left, right powerShellPathValue) (powerShellPathValue, bool) {
	if left.expand && powerShellEndsInHomeVariable(left.text) && powerShellVariableNameStart(right.text) {
		return powerShellPathValue{}, false
	}
	return powerShellPathValue{text: left.text + right.text, expand: left.expand || right.expand}, true
}

// format is the value of the -f operator: a format string of plain text and
// {N} items, and one value or a list of values. A format item with an
// alignment or a format ({0,5}, {0:x}), an escaped brace or an item with no
// value is not read.
func (e *powerShellPathEvaluator) format(pattern, operand *pwshparse.Node, bound bool) (powerShellPathValue, bool) {
	text, ok := e.value(pattern, bound)
	if !ok || text.kind != powerShellPathString || text.expand {
		return powerShellPathValue{}, false
	}
	operands := []*pwshparse.Node{operand}
	if operand != nil && operand.Type == "ArrayLiteralAst" {
		operands = operand.Kids
	}
	values := make([]powerShellPathValue, len(operands))
	for index, kid := range operands {
		value, ok := e.value(kid, bound)
		if !ok || value.kind != powerShellPathString {
			return powerShellPathValue{}, false
		}
		values[index] = value
	}
	out := powerShellPathValue{}
	rest := text.text
	for rest != "" {
		open := strings.IndexAny(rest, "{}")
		if open < 0 {
			return powerShellConcat(out, powerShellPathValue{text: rest})
		}
		if rest[open] == '}' {
			return powerShellPathValue{}, false
		}
		end := strings.IndexByte(rest[open:], '}')
		if end < 2 {
			return powerShellPathValue{}, false
		}
		item := rest[open+1 : open+end]
		index := 0
		for _, c := range item {
			if c < '0' || c > '9' || index > len(values) {
				return powerShellPathValue{}, false
			}
			index = index*10 + int(c-'0')
		}
		if index >= len(values) {
			return powerShellPathValue{}, false
		}
		if out, ok = powerShellConcat(out, powerShellPathValue{text: rest[:open]}); !ok {
			return powerShellPathValue{}, false
		}
		if out, ok = powerShellConcat(out, values[index]); !ok {
			return powerShellPathValue{}, false
		}
		rest = rest[open+end+1:]
	}
	return out, out.text != ""
}

// powerShellVariableNamed reports node, the variable name (lower case) as
// PowerShell reads it, braced or not.
func powerShellVariableNamed(node *pwshparse.Node, name string) bool {
	return node != nil && node.Type == "VariableExpressionAst" && strings.ToLower(node.Prop("VariablePath")) == name
}

// powerShellUserProfileFolder reports [Environment]::GetFolderPath(x) where x
// names the UserProfile special folder: 'UserProfile' or
// [Environment+SpecialFolder]::UserProfile, with or without System.
func powerShellUserProfileFolder(node *pwshparse.Node) bool {
	if node.Prop("Static") != "true" || len(node.Kids) != 3 || !powerShellTypeNamed(node.Kids[0], "environment") ||
		node.Kids[1] == nil || node.Kids[1].Type != "StringConstantExpressionAst" ||
		!strings.EqualFold(node.Kids[1].Str, "getfolderpath") || node.Kids[2] == nil {
		return false
	}
	folder := node.Kids[2]
	switch folder.Type {
	case "StringConstantExpressionAst":
		return strings.EqualFold(folder.Str, "userprofile")
	case "MemberExpressionAst":
		return folder.Prop("Static") == "true" && len(folder.Kids) == 2 &&
			powerShellTypeNamed(folder.Kids[0], "environment+specialfolder") && folder.Kids[1] != nil &&
			folder.Kids[1].Type == "StringConstantExpressionAst" && strings.EqualFold(folder.Kids[1].Str, "userprofile")
	}
	return false
}

// powerShellTypeNamed reports a type expression [name] or [System.name].
func powerShellTypeNamed(node *pwshparse.Node, name string) bool {
	if node == nil || node.Type != "TypeExpressionAst" {
		return false
	}
	typeName := strings.ToLower(node.Prop("TypeName"))
	return typeName == name || typeName == "system."+name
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
