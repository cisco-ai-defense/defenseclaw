// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"strings"
	"unicode"
)

// run reads from i to the end, or in a block to the } that closes it (not
// consumed), starting from st, and returns where it stopped and what the
// variables hold there. st is changed in place.
func (b *psBinder) run(i int, st psBindings, inBlock bool) (int, psBindings) {
	r := b.r
	copyTo := func(j int) {
		j = min(j, len(r))
		if j > i {
			b.put(r[i:j])
			i = j
		}
	}
	lookup := func(name string) (string, bool) {
		values := st[strings.ToLower(name)]
		if len(values) == 0 {
			return "", false
		}
		b.readings = max(b.readings, len(values))
		return values[b.choice%len(values)], true
	}
	var chain *psBindChain
	var pending psPendingBlock
	for i < len(r) && b.budget.step() && !b.budget.over {
		c := r[i]
		switch {
		case psSingleQuote(c):
			copyTo(b.scan.singleQuoted(i))
		case c == '@' && i+1 < len(r) && (psSingleQuote(r[i+1]) || psDoubleQuote(r[i+1])) && b.scan.hereStringOpen(i+2):
			copyTo(b.scan.hereString(i))
		case psDoubleQuote(c) && b.dead > 0:
			copyTo(b.scan.doubleQuoted(i))
		case psDoubleQuote(c):
			end := b.scan.doubleQuoted(i)
			text, bound := psExpandBound(string(r[i:end]), lookup)
			if bound {
				b.changed = true
			}
			b.put([]rune(text))
			i = end
		case c == '`':
			copyTo(i + 2)
		case c == '#' && b.scan.tokenStart(i):
			j := i
			for j < len(r) && r[j] != '\n' {
				j++
			}
			copyTo(j)
		case c == '<' && i+1 < len(r) && r[i+1] == '#':
			j := i + 2
			for j+1 < len(r) && (r[j] != '#' || r[j+1] != '>') {
				j++
			}
			copyTo(j + 2)
		case c == '}' && inBlock:
			return i, st
		case c == '{':
			kind, cond := pending.take(r, i)
			pending = psPendingBlock{}
			copyTo(i + 1)
			i, st = b.block(i, kind, cond, st, &chain)
		case unicode.IsLetter(c) && b.scan.tokenStart(i):
			start, j := i, i
			for j < len(r) && unicode.IsLetter(r[j]) {
				j++
			}
			copyTo(j)

			if j < len(r) && !strings.ContainsRune(" \t\r\n({;}", r[j]) {
				break
			}
			if keyword := b.keyword(strings.ToLower(string(r[start:j])), start); keyword.kind != "" {
				pending = keyword
			}
		case c == '$' && b.dead > 0:

			_, end, _ := psVariableName(r, i)
			copyTo(max(end, i+1))
		case c == '$':
			name, end, braced := psVariableName(r, i)
			if name == "" {
				copyTo(i + 1)
				break
			}
			key := strings.ToLower(name)
			after := end
			for after < len(r) && (r[after] == ' ' || r[after] == '\t') {
				after++
			}
			if b.scan.assignmentAt(end) {

				values, valueEnd, ok := b.assignedValues(after, st)
				delete(st, key)
				if !ok || r[after] != '=' {
					copyTo(end)
					break
				}
				copyTo(valueEnd)
				var kept []string
				for _, value := range values {
					if len([]rune(value)) <= psBoundValueMaxRunes && b.merge.namesStateValue(value) {
						kept = psAddValue(kept, value, b.merge, &b.overflow)
					}
				}
				if len(kept) > 0 {
					st[key] = kept
				}
				break
			}
			if strings.HasPrefix(strings.ToLower(string(r[after:min(after+3, len(r))])), "in ") && !braced {
				delete(st, key)
				copyTo(end)
				break
			}
			if value, ok := lookup(name); ok {
				b.put([]rune(managed.PowerShellLiteral(value)))
				i = end
				b.changed = true
				break
			}
			copyTo(end)
		default:
			copyTo(i + 1)
		}
	}
	return i, st
}

// take returns the keyword whose block the { at i opens, when only blanks
// lie between its condition and the {.
func (p psPendingBlock) take(r []rune, i int) (kind, cond string) {
	if p.kind == "" {
		return "", ""
	}
	j := i
	for j > p.after && (r[j-1] == ' ' || r[j-1] == '\t' || r[j-1] == '\r' || r[j-1] == '\n') {
		j--
	}
	if j != p.after {
		return "", ""
	}
	return p.kind, p.cond
}

// keyword records a block keyword read at [start, start+len(word)).
func (b *psBinder) keyword(word string, start int) psPendingBlock {
	r := b.r
	j := start + len([]rune(word))
	switch word {
	case "else", "try", "finally", "do":
		return psPendingBlock{kind: word, after: j}
	case "if", "elseif", "while", "for", "foreach", "switch", "catch", "until", "trap":
		k := j
		for k < len(r) && (r[k] == ' ' || r[k] == '\t' || r[k] == '\r' || r[k] == '\n') {
			k++
		}
		if k < len(r) && r[k] == '(' {
			if end := b.matchParen(k); end > 0 {
				return psPendingBlock{kind: word, cond: string(r[k+1 : end-1]), after: end}
			}
			return psPendingBlock{}
		}
		return psPendingBlock{kind: word, after: j}
	}
	return psPendingBlock{}
}

// matchParen returns the index after the ) that closes the ( at k, or -1.
func (b *psBinder) matchParen(k int) int {
	r := b.r
	depth := 0
	for j := k; j < len(r) && b.budget.step(); j++ {
		switch {
		case psSingleQuote(r[j]):
			j = b.scan.singleQuoted(j) - 1
		case psDoubleQuote(r[j]):
			j = b.scan.doubleQuoted(j) - 1
		case r[j] == '`':
			j++
		case r[j] == '(':
			depth++
		case r[j] == ')':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return -1
}

// psConstCondition folds the constant conditions: -1 for one that is always
// false, 1 for one that is always true, 0 for any other.
func psConstCondition(cond string) int {
	switch strings.ToLower(strings.Trim(cond, " \t\r\n()")) {
	case "$false", "$null", "0", "''", `""`, "!$true", "-not $true":
		return -1
	case "$true", "1", "!$false", "-not $false":
		return 1
	}
	return 0
}

// block reads the block whose { was just copied (i is the index after it)
// and returns the index after its } and what the variables hold after it.
func (b *psBinder) block(i int, kind, cond string, st psBindings, chain **psBindChain) (int, psBindings) {
	switch kind {
	case "if", "elseif", "else":
		if kind == "if" || *chain == nil {
			*chain = &psBindChain{before: st.clone()}
		}
		ch := *chain
		constant := 0
		if kind != "else" {
			constant = psConstCondition(cond)
		}
		dead := ch.sealed || constant < 0
		var next int
		var end psBindings
		if dead {
			next = b.runDead(i)
		} else {
			next, end = b.run(i, ch.before.clone(), true)
		}
		next = b.closeBlock(next)
		if !dead {
			ch.ends = append(ch.ends, end)
			ch.hasElse = ch.hasElse || kind == "else"
			ch.sealed = constant > 0
		}
		if b.elseFollows(next) {
			return next, st
		}
		result := psBindings{}
		for _, end := range ch.ends {
			result = psUnionBindings(result, end, b.merge, &b.overflow)
		}
		if !ch.sealed && !ch.hasElse {
			result = psUnionBindings(result, ch.before, b.merge, &b.overflow)
		}
		*chain = nil
		return next, result
	}
	if kind == "while" && psConstCondition(cond) < 0 {
		return b.closeBlock(b.runDead(i)), st
	}

	mark := len(b.out)
	entry := st
	var next int
	var end psBindings
	for round := 0; ; round++ {
		next, end = b.run(i, entry.clone(), true)
		merged := psUnionBindings(entry, end, b.merge, &b.overflow)
		if merged.size() == entry.size() {
			break
		}
		if round >= psBoundLoopRounds {
			b.overflow = true
			break
		}
		b.out = b.out[:mark]
		entry = merged
	}
	return b.closeBlock(next), psUnionBindings(st, end, b.merge, &b.overflow)
}

// runDead reads the block whose { was just copied (i is the index after it)
// as text that never runs, and returns the index of its }.
func (b *psBinder) runDead(i int) int {
	b.dead++
	next, _ := b.run(i, psBindings{}, true)
	b.dead--
	return next
}

// closeBlock copies the } at i and returns the index after it.
func (b *psBinder) closeBlock(i int) int {
	if i < len(b.r) {
		b.put(b.r[i : i+1])
		return i + 1
	}
	return i
}

// elseFollows reports that else or elseif is the next word after i.
func (b *psBinder) elseFollows(i int) bool {
	r := b.r
	for i < len(r) && (r[i] == ' ' || r[i] == '\t' || r[i] == '\r' || r[i] == '\n') {
		i++
	}
	j := i
	for j < len(r) && unicode.IsLetter(r[j]) {
		j++
	}
	word := strings.ToLower(string(r[i:j]))
	return (word == "else" || word == "elseif") && (j >= len(r) || strings.ContainsRune(" \t\r\n({", r[j]))
}

// psVariableName reads $name or ${name} at i and returns the name and the
// index after it. A drive-qualified name ($env:X, ${C:\f}) has no plain name.
func psVariableName(r []rune, i int) (name string, end int, braced bool) {
	if i+1 >= len(r) {
		return "", i + 1, false
	}
	if r[i+1] == '{' {
		for j := i + 2; j < len(r) && r[j] != '\n'; j++ {
			if r[j] == '}' {
				name = string(r[i+2 : j])
				if strings.ContainsAny(name, ":`\\/") {
					return "", j + 1, true
				}
				return name, j + 1, true
			}
		}
		return "", i + 1, true
	}
	j := i + 1
	for j < len(r) && (r[j] == '_' || unicode.IsLetter(r[j]) || unicode.IsDigit(r[j])) {
		j++
	}
	if j == i+1 || j < len(r) && r[j] == ':' {
		return "", j, false
	}
	return string(r[i+1 : j]), j, false
}

// assignedValues reads the right-hand side of an assignment whose = is at
// r[eq]: one quoted string or here-string, or one bound variable, that ends
// the statement. It returns every value the right-hand side can have.
func (b *psBinder) assignedValues(eq int, st psBindings) (values []string, end int, ok bool) {
	r := b.r
	if eq >= len(r) || r[eq] != '=' {
		return nil, 0, false
	}
	start := eq + 1
	for start < len(r) && (r[start] == ' ' || r[start] == '\t') {
		start++
	}
	if start >= len(r) {
		return nil, 0, false
	}
	var literalEnd int
	switch {
	case r[start] == '@' && start+1 < len(r) && (psSingleQuote(r[start+1]) || psDoubleQuote(r[start+1])) && b.scan.hereStringOpen(start+2):
		var body string
		literalEnd, body, ok = b.hereStringBody(start)
		if !ok {
			return nil, 0, false
		}
		if psSingleQuote(r[start+1]) {
			values = []string{body}
			break
		}
		var expanded bool
		values, expanded = psDoubleQuotedValues(`"`+body+`"`, st, b.merge.home, true, &b.overflow)
		if !expanded {
			return nil, 0, false
		}
	case psSingleQuote(r[start]):
		literalEnd = b.scan.singleQuoted(start)
		inner := string(r[start+1 : max(literalEnd-1, start+1)])
		values = []string{managed.PowerShellLiteralValue(inner)}
	case psDoubleQuote(r[start]):
		literalEnd = b.scan.doubleQuoted(start)
		var expanded bool
		values, expanded = psDoubleQuotedValues(string(r[start:literalEnd]), st, b.merge.home, false, &b.overflow)
		if !expanded {
			return nil, 0, false
		}
	case r[start] == '$':
		name, nameEnd, _ := psVariableName(r, start)
		bound := st[strings.ToLower(name)]
		if name == "" || len(bound) == 0 {
			return nil, 0, false
		}
		values, literalEnd = bound, nameEnd
	default:
		return nil, 0, false
	}

	rest := literalEnd
	for rest < len(r) && (r[rest] == ' ' || r[rest] == '\t' || r[rest] == '\r') {
		rest++
	}
	if rest < len(r) && r[rest] != ';' && r[rest] != '\n' && r[rest] != '}' {
		return nil, 0, false
	}
	return values, literalEnd, true
}

// hereStringBody returns the end of the here-string at r[start] (@' or @")
// and its text: the lines between the header line and the closing line,
// without the line break before the closing quote, as PowerShell reads it.
// ok is false when the here-string is not closed.
func (b *psBinder) hereStringBody(start int) (end int, body string, ok bool) {
	r := b.r
	end = b.scan.hereString(start)
	open := start + 2
	for open < len(r) && r[open] != '\n' {
		open++
	}

	if end < open+3 || r[end-1] != '@' || psSingleQuote(r[end-2]) != psSingleQuote(r[start+1]) ||
		end-2 > open+1 && r[end-3] != '\n' {
		return 0, "", false
	}
	text := string(r[open+1 : end-2])
	text = strings.TrimSuffix(text, "\n")
	return end, strings.TrimSuffix(text, "\r"), true
}

// psDoubleQuotedValues returns the strings a double-quoted PowerShell literal
// can hold: escapes decoded, $name and ${name} of bound variables and the
// user home expanded, one string per combination of the values the variables
// hold; combinations past the bound set *overflow. expanded is false for any other expansion ($(...), an unbound
// variable), whose value is not known. here reads the text of an expandable
// here-string, in which a doubled quote is two quotes.
func psDoubleQuotedValues(literal string, st psBindings, home string, here bool, overflow *bool) (values []string, expanded bool) {
	r := []rune(literal)
	if len(r) < 2 {
		return nil, false
	}
	parts := []string{""}
	add := func(text string) bool {
		for k := range parts {
			parts[k] += text
			if len(parts[k]) > psBoundTextMaxBytes {
				return false
			}
		}
		return true
	}
	for i := 1; i < len(r)-1; i++ {
		text := ""
		switch {
		case r[i] == '`' && i+1 < len(r)-1:
			i++
			switch r[i] {
			case 'n':
				text = "\n"
			case 'r':
				text = "\r"
			case 't':
				text = "\t"
			case '0':
				return nil, false
			default:
				text = string(r[i])
			}
		case !here && psDoubleQuote(r[i]) && i+1 < len(r)-1 && psDoubleQuote(r[i+1]):
			text = string(r[i])
			i++
		case r[i] == '$':
			if i+1 < len(r)-1 && r[i+1] == '(' {
				return nil, false
			}
			if value, end, ok := psHomeVariable(r[:len(r)-1], i, home); ok {
				text = value
				i = end - 1
				break
			}
			name, end, _ := psVariableName(r[:len(r)-1], i)
			alternatives := st[strings.ToLower(name)]
			if name == "" || len(alternatives) == 0 {
				if name == "" && (i+1 >= len(r)-1 || r[i+1] != '_' && !unicode.IsLetter(r[i+1]) && r[i+1] != '{') {
					text = string(r[i])
					break
				}
				return nil, false
			}
			var next []string
			for _, part := range parts {
				for _, alternative := range alternatives {
					if len(next) >= psBoundCombinations {
						*overflow = true
						continue
					}
					next = append(next, part+alternative)
				}
			}
			parts = next
			i = end - 1
			continue
		default:
			text = string(r[i])
		}
		if !add(text) {
			return nil, false
		}
	}
	return parts, true
}

// psHomeVariable resolves the spellings of the user home: $HOME, ${HOME},
// $env:USERPROFILE, ${env:USERPROFILE}, $env:HOME.
func psHomeVariable(r []rune, i int, home string) (value string, end int, ok bool) {
	if home == "" {
		return "", 0, false
	}
	rest := strings.ToLower(string(r[i:min(i+24, len(r))]))
	for _, spelling := range []string{"${env:userprofile}", "${env:home}", "${home}", "$env:userprofile", "$env:home", "$home"} {
		if strings.HasPrefix(rest, spelling) {
			end = i + len([]rune(spelling))
			if !strings.HasPrefix(spelling, "${") && end < len(r) && (r[end] == '_' || unicode.IsLetter(r[end]) || unicode.IsDigit(r[end])) {
				return "", 0, false
			}
			return home, end, true
		}
	}
	return "", 0, false
}

// psExpandBound replaces $name and ${name} of bound variables inside a
// double-quoted literal, leaving the rest of it as written. It reports
// whether anything was replaced; a literal with a $(...) is left unread.
func psExpandBound(literal string, lookup func(string) (string, bool)) (string, bool) {
	if !strings.ContainsRune(literal, '$') || strings.Contains(literal, "$(") {
		return literal, false
	}
	r := []rune(literal)
	var b strings.Builder
	replaced := false
	for i := 0; i < len(r); i++ {
		if r[i] == '`' && i+1 < len(r) {
			b.WriteRune(r[i])
			i++
			b.WriteRune(r[i])
			continue
		}
		if r[i] == '$' {
			if name, end, _ := psVariableName(r, i); name != "" {
				if value, ok := lookup(name); ok {
					escaped := strings.NewReplacer("`", "``", "\"", "`\"", "$", "`$").Replace(value)
					b.WriteString(escaped)
					i = end - 1
					replaced = true
					continue
				}
			}
		}
		b.WriteRune(r[i])
	}
	return b.String(), replaced
}

var psPatchDirectives = []string{"*** add file:", "*** update file:", "*** delete file:", "*** move to:"}

// psPatchRunTargets lists, as PowerShell single-quoted literals, the files
// the envelope in a statement names when the statement runs apply_patch or
// Codex's own apply-patch entry (a program run with
// --codex-run-as-apply-patch). The envelope is the statement's text, with `n
// read as a line break; a statement that only mentions an envelope or the
// flag (Write-Output, echo) runs nothing and lists none. Each target is
// judged as the Set-Content write it is.
func psPatchRunTargets(statement string, merge psMerger, budget *psBudget) []string {
	if !strings.Contains(statement, "*** ") || !merge.namesState(statement) {
		return nil
	}
	cwd := merge.cwd
	if !psRunsPatch(psWords(statement, budget), budget) || budget.over {
		return nil
	}
	const maxTargets = 64
	var targets []string
	envelope := strings.NewReplacer("`n", "\n", "\r\n", "\n", "\r", "\n").Replace(statement)
	for _, line := range strings.Split(envelope, "\n") {
		line = strings.TrimSpace(line)
		for _, directive := range psPatchDirectives {
			if len(line) < len(directive) || !strings.EqualFold(line[:len(directive)], directive) {
				continue
			}
			path := strings.Trim(strings.TrimSpace(line[len(directive):]), "'\"")
			if path == "" {
				continue
			}
			if cwd != "" && !psAbsolutePath(path) {
				path = strings.TrimRight(cwd, `\/`) + `\` + path
			}
			targets = append(targets, managed.PowerShellLiteral(path))
			if len(targets) >= maxTargets {
				return targets
			}
		}
	}
	return targets
}

const psLauncherDepth = 8

// psRunsPatch reports that the statement runs the patch tool: the program it
// starts is apply_patch, or Codex's own (a name with codex in it) given
// --codex-run-as-apply-patch, also when cmd /c or Start-Process starts it.
// The program is the one in command position: a launcher whose arguments only
// mention Codex or carry the flag as text (Start-Process whoami.exe, cmd /c
// echo) applies nothing.
func psRunsPatch(words []psWord, budget *psBudget) bool {
	k := 0
	if len(words) > 1 && (words[0].text == "&" || words[0].text == ".") {
		k = 1
	}
	if k >= len(words) {
		return false
	}
	var line []string
	switch psExecutableName(psUnquote(words[k].text, budget)) {
	case "start-process", "saps", "start":
		file, arguments, positional := psStartProcessParts(psJoinListWords(words[k:], budget), budget)
		if file == "" {
			return false
		}
		line = []string{psUnquote(file, budget)}
		for _, list := range append([]string{arguments}, positional...) {
			for _, part := range psSplitArguments(psArrayBody(list), budget) {
				line = append(line, psUnquote(part, budget))
			}
		}
	default:
		for _, word := range words[k:] {
			line = append(line, psUnquote(word.text, budget))
		}
	}
	return psLineRunsPatch(line, 0)
}

// psLineRunsPatch reports a command line (program first) that runs the patch
// tool, through the launchers cmd /c, start, call, if, else and do: a launcher
// runs the command it names, so the program in command position decides.
func psLineRunsPatch(line []string, depth int) bool {
	if len(line) == 0 {
		return false
	}
	if depth > psLauncherDepth {
		return true
	}
	program := psExecutableName(strings.TrimLeft(psCmdUnquote(line[0]), "@"))
	switch {
	case program == "apply_patch" || program == "applypatch":
		return true
	case strings.Contains(program, "codex"):
		return psHasPatchFlag(line[1:])
	case program == "cmd":
		return psCmdRunsPatch(line[1:], depth)
	case program == "call" || program == "else" || program == "do":
		return psLineRunsPatch(line[1:], depth+1)
	case program == "if":
		return psCmdSegmentsRunPatch([][]string{line}, depth+1)
	case program == "start":
		return psLineRunsPatch(psCmdStartCommand(line[1:]), depth+1)
	}
	return false
}

// psCmdUnquote drops the double quotes cmd would drop from a word.
func psCmdUnquote(word string) string {
	return strings.ReplaceAll(word, `"`, "")
}

// psCmdStartCommand returns the command line cmd's start runs: start
// ["title"] [/d dir] [/node n] [/affinity mask] [other /options] program
// arguments. The first quoted word is the window title, wherever it stands
// among the options, so it is never the program; /d, /node, /affinity and
// /machine take the word after them.
func psCmdStartCommand(args []string) []string {
	titled := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, `"`) && !titled:
			titled = true
		case strings.HasPrefix(arg, "/"):
			switch strings.ToLower(arg) {
			case "/d", "/node", "/affinity", "/machine":
				i++
			}
		default:
			return args[i:]
		}
	}
	return nil
}

type psCmdTruth int

const (
	psCmdUnknown psCmdTruth = iota // cmd decides at run time: both branches may run
	psCmdTrue                      // only the command runs
	psCmdFalse                     // only the else runs
)
