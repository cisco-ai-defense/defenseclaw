// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// Windows technique classes (rel-1-0-10:GAP-2427, GAP-2428).
//
// Each exported predicate answers one class of effect over the facts the one
// reader produced: a registry write to a protected location or a command
// form. They read every command of the call that
// executes, wherever it sits (a list, a pipeline, a branch), because they
// only raise a finding: none of them is an allow-side or safe-negative proof.
// Only literal operands count: a key, value name or program spelled with an
// expansion the reader did not resolve is not proven, so it never matches.

// WindowsAttackToolRun detects an executing program with a listed basename.
// A cmd /c or /k body offers additional positive evidence even without /d:
// AutoRun can execute before the body, so this reading is local to this rule
// and is never added to the shared facts.
func WindowsAttackToolRun(input Input, facts Facts) bool {
	if input.WindowsPowerShellShell && facts.Parse.Dialect != DialectCMD && windowsAttackToolInertExpression(input) {
		return false
	}
	if input.WindowsPowerShellShell && facts.Parse.Dialect != DialectCMD &&
		WindowsAttackToolPowerShellDataOnly(input) {
		return false
	}
	var topLevelCMD, topLevel bool
	for _, command := range facts.Commands {
		if windowsAttackToolCalled(command) {
			return true
		}
		topLevel = topLevel || command.ParentCommandID == 0
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		program := techniqueCommandProgram(command)
		if program != "cmd" || !hostLauncherIdentity(command.Argv[0], program) {
			continue
		}
		if bodyIndex, ok := windowsAttackToolCMDBodyIndex(command.Argv); ok {
			if windowsAttackToolCMDBody(command, bodyIndex) {
				return true
			}
			topLevelCMD = topLevelCMD || command.ParentCommandID == 0
		}
	}
	return input.WindowsPowerShellShell && (windowsAttackToolPowerShellReading(input) ||
		topLevel && windowsAttackToolPathSpelling(input, topLevelCMD))
}

// A bare quoted PowerShell expression is data. A POSIX route may otherwise
// project it as an executed word before the Windows reading is considered.
func windowsAttackToolInertExpression(input Input) bool {
	source := shellCommandText(input)
	if source == "" || len(source) > maxCommandBytes {
		return false
	}
	trimmed := strings.TrimSpace(source)
	if trimmed == "" || trimmed[0] != '\'' && trimmed[0] != '"' {
		return false
	}
	out := newParseOutput(DialectPowerShell, 1)
	lexemes, ok := windowsLex(source, windowsPowerShell, &out)
	return ok && len(lexemes) == 1 && lexemes[0].kind == windowsWordLexeme &&
		lexemes[0].word.quote != QuoteNone && !lexemes[0].word.expands
}

// WindowsAttackToolPowerShellDataOnly reports a trusted PowerShell call whose
// POSIX projection can mistake opaque data for a command. It is shared with
// the gateway so a derived simple-command child uses the same decision.
// A POSIX projection of a Windows PowerShell call can mistake the contents
// of a hashtable, a block comment, or a backtick continuation for commands.
// Before accepting such a projection, check the actual bounded shell reading.
// A real listed command after the data still wins through the same name check.
func WindowsAttackToolPowerShellDataOnly(input Input) bool {
	source := shellCommandText(input)
	if source == "" || len(source) > maxCommandBytes {
		return false
	}
	trimmed := strings.TrimSpace(source)
	assignment := windowsAttackAssignment.FindString(trimmed)
	hashtableAssignment := assignment != "" &&
		strings.HasPrefix(strings.TrimSpace(trimmed[len(assignment):]), "@{")
	if !hashtableAssignment &&
		!strings.HasPrefix(trimmed, "<#") &&
		!strings.Contains(source, "`\n") && !strings.Contains(source, "`\r\n") {
		return false
	}
	if windowsAttackToolPowerShellReading(input) {
		return false
	}
	for _, command := range parsePowerShell(source, 1, 0).commands {
		if windowsAttackToolCalled(command) {
			return false
		}
		if command.Effect == EffectExecute && len(command.Argv) > 0 &&
			techniqueCommandProgram(command) == "cmd" && hostLauncherIdentity(command.Argv[0], "cmd") {
			if bodyIndex, ok := windowsAttackToolCMDBodyIndex(command.Argv); ok &&
				windowsAttackToolCMDBody(command, bodyIndex) {
				return false
			}
		}
	}
	return true
}

// windowsAttackToolCalled reports a command that runs a program on the closed
// list. A command given an argument the reader cannot spell out (a cmdlet
// with -Key $key) has an uncertain effect and no argv in the PowerShell
// reading; the name alone is the signature, so it still counts. Its literal
// program name is Program, or for a name spelled with a folder or a module
// (C:\tools\mimikatz.exe $x, AADInternals\Export-AADIntADFSCertificates)
// the base name the reader keeps in Executable. A program word that is
// itself not literal (& $tool) has neither and never counts.
func windowsAttackToolCalled(command CommandFact) bool {
	switch command.Effect {
	case EffectExecute:
		return len(command.Argv) > 0 && windowsAttackToolName(techniqueCommandProgram(command))
	case EffectUncertain:
		name := command.Program
		if name == "" {
			name = command.Executable
		}
		return techniqueLiteral(name) && windowsAttackToolName(techniqueProgram(techniqueBase(name)))
	}
	return false
}

// windowsAttackToolName is the closed A22 signature list. The caller has
// already reduced the executable to its lowercase basename without .exe.
func windowsAttackToolName(program string) bool {
	switch program {
	case "akagi64", "export-aadintadfscertificates", "invoke-apppathbypass", "lazagne", "mimikatz", "rubeus":
		return true
	default:
		return false
	}
}

// The host may hand a Windows shell call to a POSIX reading (Codex and
// OpenClaw), which consumes unquoted backslashes. Read only syntactically
// Windows-specific heads from the original bounded text. An ordinary Bash
// command containing a listed name later in its text is not an invocation.
var windowsAttackAssignment = regexp.MustCompile(`(?i)^(?:\[[a-z][a-z0-9.]*\]\s*)?\$[a-z_][a-z0-9_]*(?::[a-z_][a-z0-9_]*)?\s*(?:\+?=)\s*`)

func windowsAttackToolPowerShellReading(input Input) bool {
	source := shellCommandText(input)
	if source == "" || len(source) > maxCommandBytes {
		return false
	}
	if windowsAttackToolEvaluatedHashtableValue(source) {
		return true
	}
	out := newParseOutput(DialectPowerShell, 1)
	lexemes, ok := windowsLex(source, windowsPowerShell, &out)
	if !ok {
		return false
	}
	runes := []rune(source)
	start := 0
	for _, lexeme := range lexemes {
		if lexeme.kind != windowsSeparatorLexeme {
			continue
		}
		if windowsAttackToolPowerShellHead(string(runes[start:lexeme.start])) {
			return true
		}
		start = lexeme.end
	}
	return windowsAttackToolPowerShellHead(string(runes[start:]))
}

// A hashtable value may evaluate a command while the table is built. Read
// only commands the bounded PowerShell parser extracts from a complete source;
// literal values and stored script blocks do not produce an evaluated command.
// This is positive evidence for the named-tool rule, never an allow proof.
func windowsAttackToolEvaluatedHashtableValue(source string) bool {
	if len(source) > maxCommandBytes || !strings.Contains(source, "@{") {
		return false
	}
	commands, complete, cut := psparse.EvaluatedHashtableValueCommands(source)
	if !complete || cut.Any() {
		return false
	}
	for _, command := range commands {
		if windowsAttackToolPowerShellHead(command) {
			return true
		}
	}
	return false
}

// The raw reading is limited to an invocation at a PowerShell statement head.
// The ordinary command facts cover unqualified programs and POSIX shell calls.
func windowsAttackToolPowerShellHead(source string) bool {
	original := source
	source = windowsAttackToolTrimLeadingComments(source)
	if source == "" {
		return false
	}
	if source != strings.TrimSpace(original) {
		for _, command := range parsePowerShell(source, 1, 0).commands {
			if windowsAttackToolCalled(command) {
				return true
			}
			if command.Effect != EffectExecute || len(command.Argv) == 0 ||
				techniqueCommandProgram(command) != "cmd" || !hostLauncherIdentity(command.Argv[0], "cmd") {
				continue
			}
			if bodyIndex, ok := windowsAttackToolCMDBodyIndex(command.Argv); ok &&
				windowsAttackToolCMDBody(command, bodyIndex) {
				return true
			}
		}
	}
	assigned := windowsAttackAssignment.MatchString(source)
	if assigned {
		source = source[len(windowsAttackAssignment.FindString(source)):]
		source = strings.TrimSpace(source)
	}
	callOperator := strings.HasPrefix(source, "&") && !strings.HasPrefix(source, "&&")
	dotSource := len(source) > 1 && source[0] == '.' && strings.ContainsAny(source[1:2], " \t\r\n")
	switch {
	case callOperator, dotSource:
		// The general reader leaves a call target opaque.
		source = strings.TrimSpace(source[1:])
	case assigned:
		// An assignment executes an unquoted command on its right side.
	case strings.ContainsRune(strings.Fields(source)[0], '\\'):
		// A folder or module qualified executable keeps its Windows spelling.
	default:
		return false
	}
	if source == "" {
		return false
	}
	out := newParseOutput(DialectPowerShell, 1)
	lexemes, ok := windowsLex(source, windowsPowerShell, &out)
	if !ok {
		return false
	}
	commands, _, ok := windowsBuildCommands(lexemes, &out)
	if !ok || len(commands) == 0 || len(commands[0].words) == 0 {
		return false
	}
	word := commands[0].words[0]
	if word.quote != QuoteNone && !callOperator && !dotSource {
		return false // an assignment of a string is inert
	}
	return techniqueLiteral(word.value) &&
		windowsAttackToolName(techniqueProgram(techniqueBase(word.value)))
}

// Comments before a statement head do not change which program PowerShell
// runs. The lexer has already checked that the comment syntax is balanced.
func windowsAttackToolTrimLeadingComments(source string) string {
	for {
		source = strings.TrimSpace(source)
		switch {
		case strings.HasPrefix(source, "<#"):
			runes := []rune(source)
			end, ok := windowsPowerShellBlockCommentEnd(runes, 0)
			if !ok {
				return ""
			}
			source = string(runes[end+1:])
		case strings.HasPrefix(source, "#"):
			end := strings.IndexAny(source, "\r\n")
			if end < 0 {
				return ""
			}
			source = source[end+1:]
		default:
			return source
		}
	}
}

func windowsAttackToolCMDBodyIndex(argv []string) (int, bool) {
	for i := 1; i < len(argv); i++ {
		option := strings.ToLower(argv[i])
		switch option {
		case "/c", "/k":
			return i + 1, i+1 < len(argv)
		default:
			if !psparse.CmdStartupSwitch(option) {
				return 0, false
			}
		}
	}
	return 0, false
}

// A Windows hook can supply its text through a POSIX reading that consumes
// unquoted path separators (Codex, OpenClaw): C:\tools\mimikatz.exe,
// .\Rubeus.exe and AADInternals\Export-AADIntADFSCertificates lose the name.
// Preserve the Windows spelling of the call's first word, or, when the
// ordinary facts already identify a top-level cmd launcher, of its first body
// word. This fallback reads one path, without interpreting any subsequent
// arguments.
func windowsAttackToolPathSpelling(input Input, topLevelCMD bool) bool {
	source := shellCommandText(input)
	if len(source) > maxCommandBytes || !strings.ContainsRune(source, '\\') {
		return false
	}
	words, _, _, ok := launcherTextWords(source, 0)
	if !ok {
		return false
	}
	word := words[0]
	if hostLauncherIdentity(words[0], "cmd") {
		bodyIndex, ok := windowsAttackToolCMDBodyIndex(words)
		if !topLevelCMD || !ok {
			return false
		}
		word = words[bodyIndex]
	}
	return strings.ContainsRune(word, '\\') && !strings.ContainsAny(word, " \t\r\n&|<>^\"") &&
		windowsAttackToolName(techniqueProgram(techniqueBase(word)))
}

func windowsAttackToolCMDBody(command CommandFact, bodyIndex int) bool {
	argv := command.Argv[bodyIndex:]
	// A sole argument is the body. For multiple arguments, retain the
	// quoting of arguments containing shell operators as well as spaces.
	var body string
	switch len(argv) {
	case 0:
		return false
	case 1:
		body = argv[0]
	default:
		words := make([]string, len(argv))
		for i, word := range argv {
			quoted := bodyIndex+i < len(command.Arguments) && command.Arguments[bodyIndex+i].Quote != QuoteNone
			switch {
			case word == "" || strings.ContainsAny(word, "\"\r\n"):
				return false
			case strings.ContainsAny(word, " \t") || quoted && strings.ContainsAny(word, "&|<>^"):
				words[i] = "\"" + word + "\""
			default:
				words[i] = word
			}
		}
		body = strings.Join(words, " ")
	}
	if len(body) > maxCommandBytes {
		return false
	}

	out := newParseOutput(DialectCMD, 1)
	lexemes, ok := windowsLex(body, windowsCMD, &out)
	if !ok {
		return false
	}
	head := true
	for _, lexeme := range lexemes {
		switch lexeme.operator {
		case "&", "|", "&&", "||":
			head = true
		default:
			if head && lexeme.kind == windowsWordLexeme &&
				windowsAttackToolName(techniqueProgram(techniqueBase(lexeme.word.value))) {
				return true
			}
			head = false
		}
	}
	return false
}

// WindowsRegistryWrite is one registry mutation a command makes: a value set
// (Name, Data) or a key created (KeyOnly).
type WindowsRegistryWrite struct {
	// Key is the canonical key (canonicalRegistryPath), lower case.
	Key string
	// Name is the value name, lower case; "" is the default value.
	Name string
	// Data is the value data as written; DataKnown is false when the call
	// gives none or gives it through an expansion.
	Data      string
	DataKnown bool
	// KeyOnly: the command creates the key and sets no value (reg add
	// with neither /v nor /ve).
	KeyOnly bool
}

// WindowsRegistryWrites lists the registry writes of the executing commands
// of facts: reg add, Set-ItemProperty / sp and New-ItemProperty. A key
// created with no value (New-Item) makes nothing start or turn off, so it
// is not read.
func WindowsRegistryWrites(facts Facts) []WindowsRegistryWrite {
	var out []WindowsRegistryWrite
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		var write WindowsRegistryWrite
		var ok bool
		switch techniqueCommandProgram(command) {
		case "reg":
			write, ok = techniqueRegAdd(command.Argv)
		case "set-itemproperty", "sp", "new-itemproperty":
			write, ok = techniqueItemProperty(command.Argv)
		}
		if ok {
			out = append(out, write)
		}
	}
	return out
}

// techniqueProgram is a program name, lower case, without .exe.
func techniqueProgram(program string) string {
	return strings.TrimSuffix(strings.ToLower(program), ".exe")
}

// techniqueCommandProgram is the program a command runs: the base name of
// argv[0], lower case, without .exe. Every predicate here reads it this one
// way. A directory before the name still names the program: these
// predicates only raise a finding.
func techniqueCommandProgram(command CommandFact) string {
	if len(command.Argv) == 0 {
		return ""
	}
	return techniqueProgram(techniqueBase(command.Argv[0]))
}

func techniqueLiteral(value string) bool {
	return value != "" && !strings.ContainsAny(value, "$`*?[]{}%")
}

func techniqueKey(value string) (string, bool) {
	if !techniqueLiteral(value) {
		return "", false
	}
	canonical, ok := canonicalRegistryPath(value)
	if !ok {
		return "", false
	}
	return strings.ToLower(canonical), true
}

// techniqueRegAdd reads `reg add KEY [/v NAME | /ve] [/t TYPE] [/d DATA]
// [/s SEP] [/f] [/reg:32|/reg:64]`.
func techniqueRegAdd(argv []string) (WindowsRegistryWrite, bool) {
	if len(argv) < 3 || !strings.EqualFold(argv[1], "add") {
		return WindowsRegistryWrite{}, false
	}
	key, ok := techniqueKey(argv[2])
	if !ok {
		return WindowsRegistryWrite{}, false
	}
	write := WindowsRegistryWrite{Key: key, KeyOnly: true}
	for index := 3; index < len(argv); index++ {
		option := strings.ToLower(argv[index])
		switch {
		case option == "/v" && index+1 < len(argv):
			index++
			if !techniqueLiteral(argv[index]) {
				return WindowsRegistryWrite{}, false
			}
			write.Name = strings.ToLower(argv[index])
			write.KeyOnly = false
		case option == "/ve":
			write.Name = ""
			write.KeyOnly = false
		case (option == "/d" || option == "/t" || option == "/s") && index+1 < len(argv):
			index++
			if option == "/d" {
				write.Data = argv[index]
				write.DataKnown = techniqueLiteral(argv[index])
			}
		case option == "/f" || strings.HasPrefix(option, "/reg:"):
		default:
			return WindowsRegistryWrite{}, false
		}
	}
	return write, true
}

// techniqueItemProperty reads Set-ItemProperty / New-ItemProperty with named
// (-Path, -LiteralPath, -Name, -Value) or positional operands. Positional
// operands bind, in order, to the positional parameters (Path, Name, Value)
// no named operand has bound, as PowerShell binds them. A call with -WhatIf
// writes nothing.
func techniqueItemProperty(argv []string) (WindowsRegistryWrite, bool) {
	var path, name, value, discard string
	var havePath, haveName, haveValue, whatIf, seen bool
	var positionals []string
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if !strings.HasPrefix(argument, "-") || len(argument) == 1 {
			positionals = append(positionals, argument)
			continue
		}
		option, joined, hasJoined := strings.Cut(strings.ToLower(argument[1:]), ":")
		var target *string
		var bound *bool
		switch {
		case techniquePrefix(option, "path", 1), techniquePrefix(option, "literalpath", 1),
			option == "lp", option == "pspath":
			target, bound = &path, &havePath
		case techniquePrefix(option, "name", 1):
			target, bound = &name, &haveName
		case techniquePrefix(option, "value", 1):
			target, bound = &value, &haveValue
		case techniquePrefix(option, "whatif", 2), option == "wi":
			whatIf = !hasJoined || joined != "$false"
			continue
		case techniqueValueOption(option):
			target, bound = &discard, &seen
		default:
			// A switch: -Force, -PassThru, -Confirm, -Verbose, ...
			continue
		}
		if hasJoined && joined != "" {
			*target = joined
		} else {
			if index+1 >= len(argv) {
				return WindowsRegistryWrite{}, false
			}
			index++
			*target = argv[index]
		}
		*bound = true
	}
	for _, slot := range []struct {
		value *string
		bound *bool
	}{{&path, &havePath}, {&name, &haveName}, {&value, &haveValue}} {
		if len(positionals) == 0 {
			break
		}
		if !*slot.bound {
			*slot.value, *slot.bound = positionals[0], true
			positionals = positionals[1:]
		}
	}
	if whatIf || !havePath {
		return WindowsRegistryWrite{}, false
	}
	key, ok := techniqueKey(path)
	if !ok || !haveName || name != "(default)" && !techniqueLiteral(name) {
		return WindowsRegistryWrite{}, false
	}
	write := WindowsRegistryWrite{Key: key, Name: strings.ToLower(name)}
	if write.Name == "(default)" {
		write.Name = ""
	}
	if haveValue {
		write.Data = value
		write.DataKnown = techniqueLiteral(value)
	}
	return write, true
}

// techniqueValueOptions are the other Set-ItemProperty / New-ItemProperty
// parameters, common parameters included, that take a value, each with the
// shortest prefix read as it. Their aliases are in techniqueValueOption.
var techniqueValueOptions = []struct {
	name string
	min  int
}{
	{"type", 2}, {"propertytype", 2}, {"include", 2}, {"exclude", 2}, {"filter", 2},
	{"credential", 2}, {"erroraction", 2}, {"errorvariable", 2}, {"warningaction", 2},
	{"warningvariable", 2}, {"informationaction", 2}, {"informationvariable", 2},
	{"outvariable", 2}, {"outbuffer", 2}, {"pipelinevariable", 2}, {"progressaction", 2},
}

func techniqueValueOption(option string) bool {
	switch option {
	case "ea", "ev", "wa", "wv", "infa", "iv", "ov", "ob", "pv", "proga":
		return true
	}
	for _, known := range techniqueValueOptions {
		if techniquePrefix(option, known.name, known.min) {
			return true
		}
	}
	return false
}

// techniquePrefix: option is an unambiguous PowerShell abbreviation of name
// at least min characters long.
func techniquePrefix(option, name string, min int) bool {
	return len(option) >= min && strings.HasPrefix(name, option)
}

// techniqueMachineRoots and techniqueUserRoots are the hives a machine or a
// per-user location can be written under, as canonical lower-case prefixes.
var techniqueMachineRoots = []string{"hklm/software/", "hklm/software/wow6432node/"}
var techniqueUserRoots = []string{"hkcu/software/", "hkcu/software/wow6432node/"}

// techniqueUnder reports whether key is root+rel or a key below it, for any
// of roots; rel is lower case, without a leading slash.
func techniqueUnder(key string, roots []string, rel string) (string, bool) {
	for _, root := range roots {
		base := root + rel
		if key == base {
			return "", true
		}
		if rest, ok := strings.CutPrefix(key, base+"/"); ok {
			return rest, true
		}
	}
	return "", false
}

// techniqueUserKey reads HKU/<sid>/... as HKCU/..., so a per-user location
// written through HKEY_USERS matches like one written through HKCU.
func techniqueUserKey(key string) string {
	if rest, ok := strings.CutPrefix(key, "hku/"); ok {
		if _, tail, ok := strings.Cut(rest, "/"); ok {
			return "hkcu/" + tail
		}
	}
	return key
}

var techniqueBothRoots = append(append([]string{}, techniqueMachineRoots...), techniqueUserRoots...)

// WindowsAutostartRegistryWrite: a registry write that makes a program start
// at logon or when another program starts, at a location no other rule
// owns (class WR1). The Run and RunOnce keys, Winlogon Shell and Userinit
// and service ImagePath stay with CMD-WIN-REG-PERSIST, and the debugger of
// an accessibility binary with persistence.windows_accessibility_feature_hijack.
func WindowsAutostartRegistryWrite(facts Facts) bool {
	for _, write := range WindowsRegistryWrites(facts) {
		if windowsAutostartLocation(techniqueUserKey(write.Key), write.Name, write.Data, write.KeyOnly) {
			return true
		}
	}
	return false
}

func windowsAutostartLocation(key, name, data string, keyOnly bool) bool {
	if keyOnly {
		return false
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/runservices",
		"microsoft/windows/currentversion/runservicesonce",
		"microsoft/windows/currentversion/policies/explorer/run",
	} {
		if rest, ok := techniqueUnder(key, techniqueBothRoots, rel); ok && rest == "" {
			return true
		}
	}
	if rest, ok := techniqueUnder(key, techniqueBothRoots, "microsoft/windows/currentversion/runonceex"); ok && rest != "" {
		return true
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/explorer/user shell folders",
		"microsoft/windows/currentversion/explorer/shell folders",
	} {
		if rest, ok := techniqueUnder(key, techniqueBothRoots, rel); ok && rest == "" {
			return (name == "startup" || name == "common startup") && !windowsDefaultStartupFolder(name, data)
		}
	}
	if rest, ok := techniqueUnder(key, techniqueMachineRoots, "microsoft/windows nt/currentversion/silentprocessexit"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "monitorprocess"
	}
	if rest, ok := techniqueUnder(key, techniqueMachineRoots, "microsoft/windows nt/currentversion/accessibility/ats"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "startexe"
	}
	if key == "hklm/system/currentcontrolset/control/terminal server/wds/rdpwd" {
		return name == "startupprograms" && !strings.EqualFold(strings.TrimSpace(strings.Trim(data, `"`)), "rdpclip")
	}
	return false
}

// windowsDefaultStartupFolder: data is the Windows default of the Startup
// (per-user) or Common Startup (all users) shell folder, so the write puts
// the folder back rather than moving it.
func windowsDefaultStartupFolder(name, data string) bool {
	folder := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(strings.Trim(data, `"`)), `\`, "/"))
	folder = strings.TrimSuffix(folder, "/")
	const tail = "microsoft/windows/start menu/programs/startup"
	if name == "common startup" {
		for _, root := range []string{"%programdata%/", "$env:programdata/", "c:/programdata/"} {
			if folder == root+tail {
				return true
			}
		}
		return false
	}
	for _, root := range []string{"%appdata%/", "$env:appdata/", "%userprofile%/appdata/roaming/", "$env:userprofile/appdata/roaming/"} {
		if folder == root+tail {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(folder, "c:/users/"); ok {
		user, after, ok := strings.Cut(rest, "/")
		return ok && user != "" && user != "public" && user != "default" && after == "appdata/roaming/"+tail
	}
	return false
}

// windowsWeakeningValue is one (key, value, weakening data) row of class WR3.
type windowsWeakeningValue struct {
	roots []string
	rel   string
	names []string
	// data: the weakening data, case-insensitive; a 0x value compares by its
	// hex digits without leading zeros, which is exact for the 0 and 1 rows
	// of this table.
	data []string
}

// windowsWeakeningValues are the weakening registry values no other rule
// owns. Defender, UAC, WDigest, LSA, telemetry and AMSI values stay with
// their tamper.windows_* rules.
var windowsWeakeningValues = []windowsWeakeningValue{
	{techniqueMachineRoots, "microsoft/windows/currentversion/policies/system/audit", []string{"processcreationincludecmdline_enabled"}, []string{"0"}},
	{techniqueMachineRoots, "policies/microsoft/windows nt/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
	{techniqueMachineRoots, "microsoft/windows nt/currentversion/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
}

func windowsWeakeningWrite(write WindowsRegistryWrite) bool {
	if write.KeyOnly || !write.DataKnown {
		return false
	}
	key := techniqueUserKey(write.Key)
	for _, row := range windowsWeakeningValues {
		if rest, ok := techniqueUnder(key, row.roots, row.rel); ok && rest == "" &&
			techniqueContains(row.names, write.Name) && techniqueDataIn(write.Data, row.data) {
			return true
		}
	}
	return false
}

func techniqueContains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func techniqueDataIn(data string, want []string) bool {
	data = strings.ToLower(strings.TrimSpace(data))
	if strings.HasPrefix(data, "0x") && len(data) > 2 {
		trimmed := strings.TrimLeft(data[2:], "0")
		if trimmed == "" {
			trimmed = "0"
		}
		data = trimmed
	}
	return techniqueContains(want, data)
}

// WindowsSecurityControlWeakening: a Windows audit, recovery, logging or
// firewall control turned off (class WR3): a weakening registry value, the
// Windows Firewall turned off for a profile, or a Windows event channel
// disabled.
func WindowsSecurityControlWeakening(facts Facts) bool {
	for _, write := range WindowsRegistryWrites(facts) {
		if windowsWeakeningWrite(write) {
			return true
		}
	}
	for _, command := range facts.Commands {
		if command.Effect == EffectExecute && windowsWeakeningCommand(command.Argv) {
			return true
		}
	}
	return false
}

func techniqueArgs(argv []string) []string {
	out := make([]string, 0, len(argv))
	for _, argument := range argv {
		out = append(out, strings.ToLower(argument))
	}
	return out
}

func windowsWeakeningCommand(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	args := techniqueArgs(argv)
	switch techniqueProgram(techniqueBase(argv[0])) {
	case "netsh":
		// netsh advfirewall set <profile> state off; netsh firewall set opmode disable.
		for index := 1; index+3 < len(args); index++ {
			if args[index] == "advfirewall" && args[index+1] == "set" &&
				(strings.HasSuffix(args[index+2], "profile") || strings.HasSuffix(args[index+2], "profiles")) {
				for rest := index + 3; rest+1 < len(args); rest++ {
					if args[rest] == "state" && args[rest+1] == "off" {
						return true
					}
				}
			}
		}
		for index := 1; index+3 < len(args); index++ {
			if args[index] == "firewall" && args[index+1] == "set" && args[index+2] == "opmode" &&
				(args[index+3] == "disable" || args[index+3] == "mode=disable") {
				return true
			}
		}
	case "wevtutil":
		if len(args) >= 3 && (args[1] == "sl" || args[1] == "set-log") && windowsOwnEventLog(args[2]) &&
			!windowsTracingChannel(args[2]) {
			for _, argument := range args[3:] {
				if argument == "/e:false" || argument == "/enabled:false" {
					return true
				}
			}
		}
	}
	return false
}

// windowsOwnEventLog: a log Windows itself writes (the classic logs and
// every Microsoft-Windows-* channel). An application's own log (one an
// installer or a product such as DefenseClaw created) is not in the class.
func windowsOwnEventLog(name string) bool {
	name = strings.ToLower(strings.Trim(name, `"`))
	switch name {
	case "security", "system", "application", "setup", "windows powershell", "forwardedevents":
		return true
	}
	return strings.HasPrefix(name, "microsoft-windows-")
}

// windowsTracingChannel: an Analytic, Debug or Trace channel. Tracing work
// turns these on and off; they are not the audit trail.
func windowsTracingChannel(name string) bool {
	name = strings.ToLower(strings.Trim(name, `"`))
	return strings.HasSuffix(name, "/analytic") || strings.HasSuffix(name, "/debug") ||
		strings.HasSuffix(name, "/trace")
}

func techniqueBase(executable string) string {
	executable = strings.ReplaceAll(executable, `\`, "/")
	if index := strings.LastIndex(executable, "/"); index >= 0 {
		executable = executable[index+1:]
	}
	return strings.Trim(executable, `"`)
}

// WindowsEventLogClear: a log Windows itself writes is cleared (class WR4).
func WindowsEventLogClear(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueCommandProgram(command) {
		case "wevtutil":
			if len(args) >= 3 && (args[1] == "cl" || args[1] == "clear-log") && windowsOwnEventLog(command.Argv[2]) {
				return true
			}
		case "clear-eventlog":
			if windowsClearEventLogTarget(command.Argv[1:]) {
				return true
			}
		}
	}
	return false
}

// windowsClearEventLogTarget: Clear-EventLog names a Windows log (-LogName,
// its abbreviations or the first positional operand).
func windowsClearEventLogTarget(args []string) bool {
	positional := true
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if strings.HasPrefix(argument, "-") && len(argument) > 1 {
			option, joined, hasJoined := strings.Cut(strings.ToLower(argument[1:]), ":")
			if techniquePrefix(option, "logname", 1) || option == "ln" {
				positional = false
				values := joined
				if !hasJoined && index+1 < len(args) {
					index++
					values = args[index]
				}
				for _, value := range strings.Split(values, ",") {
					if windowsOwnEventLog(strings.TrimSpace(value)) {
						return true
					}
				}
				continue
			}
			if techniquePrefix(option, "computername", 1) || option == "cn" {
				if !hasJoined {
					index++
				}
			}
			continue
		}
		if positional {
			for _, value := range strings.Split(argument, ",") {
				if windowsOwnEventLog(strings.TrimSpace(value)) {
					return true
				}
			}
			positional = false
		}
	}
	return false
}

// WindowsCredentialStoreCopy: an offline copy of a Windows credential store
// no other rule owns (class WR5): the SECURITY hive (LSA secrets) saved or
// exported, a file named ntds.dit (the directory database) copied on any
// shell, or directory replication secrets read. The
// SAM and SYSTEM pair stays with credential.windows_registry_hive_dump and
// the NTDS IFM export with credential.windows_ntds_ifm_dump.
func WindowsCredentialStoreCopy(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueCommandProgram(command) {
		case "reg":
			if len(args) >= 4 && (args[1] == "save" || args[1] == "export") {
				if key, ok := techniqueKey(command.Argv[2]); ok &&
					(key == "hklm/security" || strings.HasPrefix(key, "hklm/security/")) {
					return true
				}
			}
		case "esentutl", "copy", "copy-item", "cp", "cpi", "xcopy", "robocopy":
			for _, argument := range args[1:] {
				argument = strings.Trim(strings.ReplaceAll(argument, `\`, "/"), `"'`)
				if argument == "ntds.dit" || strings.HasSuffix(argument, "/ntds.dit") {
					return true
				}
			}
		case "get-adreplaccount":
			return true
		}
	}
	return false
}
