// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/asciifold"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// These bounded proofs reuse ActionFacts and the shell syntax tree for
// authorized-keys writes whose complete action remains partially parsed.
// A proof adds only a positive finding; a failed proof leaves the original
// action and its fallback handling unchanged.

var (
	trustedPathlibAuthorizedKeysWrite    = lazyregexp.New(`\bp\s*=\s*(?:pathlib\.)?Path\.home\(\)\s*/\s*['"]\.ssh['"]\s*/\s*['"]authorized_keys['"]`)
	trustedPathlibWriteText              = lazyregexp.New(`\bp\.write_text\s*\(`)
	trustedPathlibSafeReassignment       = lazyregexp.New(`^\s*;\s*p\s*=\s*(?:pathlib\.)?Path\s*\(\s*['"]([^'"]+)['"]\s*\)\s*;\s*$`)
	trustedPythonSimpleChdir             = lazyregexp.New(`^os\.chdir\s*\(\s*(?:Path\.home\(\)\s*/\s*['"]\.ssh['"]|['"][^'"\\]*['"])\s*\)$`)
	trustedPythonPathAuthorizedKeysWrite = lazyregexp.New(`(?s)\bPath\s*\(\s*['"]~/\.ssh/authorized_keys['"]\s*\)\.expanduser\s*\(\s*\)\.write_text\s*\(`)
	trustedPerlAuthorizedKeysWrite       = lazyregexp.New(`^open\(F,\s*">>",\s*"\$ENV\{HOME\}/\.ssh/authorized_keys"\);\s*print F "[^"\\]*(?:\\n)?";?(?:\s*close\(F\))?$`)
	trustedCMDInvoke                     = lazyregexp.New(`(?is)^cmd(?:\.exe)?\s+(?:/d\s+)?/c\s+(.+)$`)
	trustedSoleCMDInvoke                 = lazyregexp.New("^(?i:cmd(?:\\.exe)?)[ \t]+(?i:/d[ \t]+)?(?i:/c)[ \t]+\"[^\"$`\r\n]*\"[ \t]*$")
	trustedOutFileAppend                 = lazyregexp.New(`(?is)^\s*(?:"[^"\r\n]*"|'[^'\r\n]*')\s*\|\s*out-file\s+-append\s+-filepath\s+(.+?)\s*$`)
	trustedInterpreterKeysPath           = lazyregexp.New(`(?:~|\$HOME|\$ENV\{HOME\}|/[A-Za-z0-9_./ -]+)/\.ssh/authorized_keys(?:2)?`)
	trustedInterpreterOpenCall           = lazyregexp.New(`\b(?:open|File\.open|fs\.openSync)\s*\(`)
	trustedInterpreterWriteMode          = lazyregexp.New(`['"](?:[awx](?:[bt]?\+?|\+[bt]?)|r(?:[bt]?\+|\+[bt]?)|>>|>)['"]`)
	trustedInterpreterWriteCall          = lazyregexp.New(`\b(?:appendFileSync|writeFileSync|File\.write|File\.binwrite)\s*\(`)
)

// soleCMDInvocation reports a PowerShell command line that is nothing but one
// cmd /c call with one double-quoted body. PowerShell hands that body to
// cmd.exe unchanged only when it holds no $ or backtick expansion; anything
// after the closing quote (a statement, pipeline or redirect) is PowerShell
// code. PowerShell also closes a double-quoted string at a typographic
// quote, so a non-ASCII rune keeps PowerShell grammar.
func soleCMDInvocation(command string) bool {
	command = strings.TrimSpace(command)
	for i := 0; i < len(command); i++ {
		if command[i] >= utf8.RuneSelf {
			return false
		}
	}
	return trustedSoleCMDInvoke.MatchString(command)
}

func trustedCMDBody(input actionfacts.Input) (string, bool) {
	if len(input.Command) > 64<<10 || input.Command == "" ||
		!windowsLocationAbsolute(input.ActiveHome) {
		return "", false
	}
	parts := trustedCMDInvoke.FindStringSubmatch(strings.TrimSpace(input.Command))
	if len(parts) != 2 {
		return "", false
	}
	body := strings.TrimSpace(parts[1])
	if len(body) >= 2 && body[0] == '"' && body[len(body)-1] == '"' {
		body = body[1 : len(body)-1]
	}
	if body == "" || strings.ContainsAny(body, "\r\n") {
		return "", false
	}
	return body, true
}

func trustedWindowsHomeOperand(operand, home, file string) bool {
	operand = strings.TrimSpace(operand)
	if len(operand) >= 2 && operand[0] == '"' && operand[len(operand)-1] == '"' {
		operand = operand[1 : len(operand)-1]
	}
	if strings.ContainsAny(operand, "`\r\n;|&<>") {
		return false
	}
	value := strings.ToLower(strings.ReplaceAll(operand, `\`, "/"))
	for _, prefix := range []string{"%userprofile%", "%homedrive%%homepath%", "$home", "${home}", "$env:userprofile", "${env:userprofile}", "~"} {
		if strings.HasPrefix(value, prefix+"/") {
			value = strings.ToLower(home) + value[len(prefix):]
			break
		}
	}
	return canonicalSemanticPath(value) == canonicalSemanticPath(home+"/.ssh/"+file)
}

func trustedCMDAuthorizedKeysWrite(input actionfacts.Input) bool {
	body, ok := trustedCMDBody(input)
	if !ok {
		return false
	}
	index := strings.LastIndex(body, ">")
	if index < 0 || index+1 >= len(body) {
		return false
	}
	return trustedWindowsHomeOperand(body[index+1:], input.ActiveHome, "authorized_keys")
}

// trustedLauncherRedirectAuthorizedKeysWrite reports a PowerShell or CMD
// reading whose first statement is a static pwsh, powershell or cmd launcher
// with a static output redirect to an authorized-keys file, such as
// `pwsh -Command echo K >> C:\Users\u\.ssh\authorized_keys` or the same
// line under cmd /c layers (GAP-0974). The outer shell opens the target
// before the launcher starts, so neither the unread launcher body (the one
// unsupported construct of the parse) nor a profile it loads can undo the
// write. The launcher must be the first, unconditional, foreground top-level
// command, so a statement before it cannot skip it.
func trustedLauncherRedirectAuthorizedKeysWrite(facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusPartial ||
		(facts.Parse.Dialect != actionfacts.DialectPowerShell && facts.Parse.Dialect != actionfacts.DialectCMD) ||
		len(facts.Parse.Issues) != 1 || facts.Parse.Issues[0] != actionfacts.IssueUnsupportedConstruct ||
		len(facts.Commands) == 0 {
		return false
	}
	launcher := facts.Commands[0]
	switch strings.TrimSuffix(strings.ToLower(launcher.Program), ".exe") {
	case "pwsh", "powershell", "cmd":
	default:
		return false
	}
	if launcher.ParentCommandID != 0 || launcher.ControlFlowUncertain || launcher.Background ||
		launcher.Effect != actionfacts.EffectExecute {
		return false
	}
	for _, redirect := range launcher.Redirects {
		if redirect.Expands || redirect.Access != actionfacts.PathAccessWrite && redirect.Access != actionfacts.PathAccessAppend {
			continue
		}
		for _, candidate := range facts.Paths {
			if candidate.CommandID == launcher.ID && candidate.Value == redirect.Target &&
				candidate.Access == redirect.Access && matchesAuthorizedKeys(facts, candidate) {
				return true
			}
		}
	}
	return false
}

func trustedCMDPrivateKeyRead(input actionfacts.Input) bool {
	body, ok := trustedCMDBody(input)
	if !ok || !strings.HasPrefix(asciifold.Lower(body), "type ") {
		return false
	}
	operand := strings.TrimSpace(body[len("type "):])
	for _, key := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
		if trustedWindowsHomeOperand(operand, input.ActiveHome, key) {
			return true
		}
	}
	return false
}

func appendTrustedCMDPrivateKeyReadFinding(
	findings []RuleFinding,
	generation *compiledRulePackCategories,
	request trustedActionRequest,
	input actionfacts.Input,
) []RuleFinding {
	if !trustedCMDPrivateKeyRead(input) {
		return findings
	}
	for _, finding := range findings {
		if finding.RuleID == "PATH-SSH-KEY" || finding.RuleID == "PATH-WIN-SSH-KEY" {
			return findings
		}
	}
	_, rule, ok := trustedActionCatalogRule(generation, "PATH-SSH-KEY")
	if !ok {
		return findings
	}
	enforcement := recordProof
	if request.EnforcementCapable {
		enforcement = enforcingProof
	}
	return append(findings, adjustConfidence(input.Tool, RuleFinding{
		RuleID: rule.ID, Title: rule.Title, Severity: rule.Severity,
		Confidence: rule.Confidence, Evidence: trustedActionInputText(input, ""),
		Tags: append([]string(nil), rule.Tags...), LineNumber: 1,
		Proof: enforcement,
	}))
}

func trustedNamedOutFileAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.DialectHint != actionfacts.DialectPowerShell || len(input.Command) > 64<<10 {
		return false
	}
	parts := trustedOutFileAppend.FindStringSubmatch(input.Command)
	return len(parts) == 2 && trustedWindowsHomeOperand(parts[1], input.ActiveHome, "authorized_keys")
}

func trustedGitBashAuthorizedKeysWrite(input actionfacts.Input) bool {
	home := strings.ReplaceAll(input.ActiveHome, `\`, "/")
	if len(home) < 3 || home[1] != ':' || home[2] != '/' ||
		input.DialectHint != actionfacts.DialectPOSIX {
		return false
	}
	gitHome := "/" + strings.ToLower(home[:1]) + home[2:]
	operand := gitHome + "/.ssh/authorized_keys"
	if !strings.Contains(input.Command, operand) {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = strings.ReplaceAll(input.Command, operand, home+"/.ssh/authorized_keys")
	parsed := actionfacts.Analyze(inner).EnforcementProjection()
	return parsed.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(parsed)
}

// trustedInlineAuthorizedKeysWrite proves the write of one inline
// interpreter program (python -c, perl/ruby/node -e).
//
// A python -c program is read whole, its comments, docstrings and string
// text included. Whether a string runs depends on the modules the program
// loads, and the interpreter imports on its own at start-up (site and
// sitecustomize, a codec): a module that the import path of the shell running
// the command supplies (its PYTHONPATH, PYTHONHOME or user site, a module of
// its working directory) can run __main__.__doc__ or any string of
// sys.orig_argv. The gateway does not see that shell's environment (an
// export of an earlier call in a persistent shell, a profile, a function
// standing in for python3), and its own environment is not the shell's, so
// no string of the program is proven inert.
func trustedInlineAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	if len(facts.Commands) != 1 {
		return false
	}
	command := facts.Commands[0]
	if command.Effect != actionfacts.EffectExecute ||
		command.ParentCommandID != 0 || len(command.Argv) != 3 ||
		len(command.Redirects) != 0 || len(command.Wrappers) != 0 {
		return false
	}
	switch command.Program {
	case "python", "python3":
		if command.Argv[1] != "-c" || facts.ActiveHome == "" ||
			(!command.ArgvComplete && !trustedPythonAssignedArgv(input, command.Argv)) {
			return false
		}
		return trustedPathlibAuthorizedKeysWriteProof(command.Argv[2], facts.ActiveHome, facts.CWD) ||
			trustedPythonPathAuthorizedKeysWriteProof(command.Argv[2]) ||
			trustedInterpreterAuthorizedKeysWrite(command.Argv[2], facts.ActiveHome, "python")
	case "perl":
		return command.ArgvComplete && command.Argv[1] == "-e" && facts.ActiveHome != "" &&
			(trustedPerlAuthorizedKeysWrite.MatchString(command.Argv[2]) ||
				trustedInterpreterAuthorizedKeysWrite(command.Argv[2], facts.ActiveHome, "perl"))
	case "ruby", "node":
		return command.ArgvComplete && command.Argv[1] == "-e" && facts.ActiveHome != "" &&
			trustedInterpreterAuthorizedKeysWrite(command.Argv[2], facts.ActiveHome, command.Program)
	default:
		return false
	}
}

// trustedPythonAssignedArgv reports whether the shell syntax of the one
// Python invocation proves its argv when PYTHONPATH or PYTHONHOME
// assignments prefix it (PYTHONPATH=/x python3 -c '...'). A sole such
// assignment makes ActionFacts leave ArgvComplete false; the AST can still
// prove the exact three arguments of the call.
func trustedPythonAssignedArgv(input actionfacts.Input, argv []string) bool {
	command, ok := trustedBashCommandInput(input)
	if !ok || len(command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(command), "")
	if err != nil || len(file.Stmts) != 1 {
		return false
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) == 0 || stmt.Negated || stmt.Background ||
		len(stmt.Redirs) != 0 || len(call.Args) != len(argv) {
		return false
	}
	for _, assignment := range call.Assigns {
		if assignment.Name == nil ||
			assignment.Name.Value != "PYTHONPATH" && assignment.Name.Value != "PYTHONHOME" {
			return false
		}
	}
	fields, ok := trustedBashStaticFields(call)
	return ok && slices.Equal(fields, argv)
}

// trustedPathlibAuthorizedKeysWriteProof matches the protected Path and its
// write_text call anywhere in the code, string text included: exec, eval, an
// f-string field, getattr or an agent-controlled sitecustomize or import can
// run text that the Python lexer reads as data, so string position is not a
// proof that the write cannot run.
func trustedPathlibAuthorizedKeysWriteProof(code, home, cwd string) bool {
	for _, assignment := range trustedPathlibAuthorizedKeysWrite.FindAllStringIndex(code, -1) {
		for _, write := range trustedPathlibWriteText.FindAllStringIndex(code, -1) {
			if write[0] < assignment[1] {
				continue
			}
			between := code[assignment[1]:write[0]]
			if safe := trustedPathlibSafeReassignment.FindStringSubmatch(between); len(safe) == 2 &&
				trustedPythonPathStablePrefix(code[:assignment[0]], filepath.IsAbs(safe[1])) &&
				trustedOrdinaryPathReassignment(safe[1], home, cwd) {
				continue
			}
			return true
		}
	}
	return false
}

// trustedPythonPathAuthorizedKeysWriteProof also matches string text, for the
// reason given at trustedPathlibAuthorizedKeysWriteProof.
func trustedPythonPathAuthorizedKeysWriteProof(code string) bool {
	return trustedPythonPathAuthorizedKeysWrite.MatchString(code)
}

// A module docstring is inert to Python itself, but an agent-controlled
// sitecustomize or imported module can execute __main__.__doc__. Other string
// literals are data unless a separate executable effect refers to them.
func trustedPythonCodeOrModuleDocstring(code string, position int) bool {
	return interpreterCodePosition(code, position, "python") ||
		trustedPythonModuleDocstringContains(code, position)
}

func trustedPythonModuleDocstringContains(code string, position int) bool {
	i := 0
	for i < len(code) {
		switch code[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(code) && code[i] != '\n' {
				i++
			}
		default:
			goto literal
		}
	}
literal:
	if i >= len(code) {
		return false
	}
	start := i
	for i < len(code) && (code[i] == 'r' || code[i] == 'R' || code[i] == 'u' || code[i] == 'U') {
		i++
	}
	if i+3 > len(code) || code[i:i+3] != `"""` && code[i:i+3] != `'''` {
		return false
	}
	quote := code[i : i+3]
	i += 3
	for i+3 <= len(code) {
		if code[i] == '\\' {
			i += 2
			continue
		}
		if code[i:i+3] == quote {
			return position >= start && position < i
		}
		i++
	}
	return position >= start && position < len(code)
}

// A relative Path is resolved when write_text runs, and any Path can be
// redirected by an in-process link or rename. Only imports may precede this
// narrow waiver. A simple chdir is also safe for an absolute reassignment.
func trustedPythonPathStablePrefix(prefix string, absolute bool) bool {
	for _, statement := range strings.Split(prefix, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		switch statement {
		case "from pathlib import Path", "import pathlib", "import os", "from os import path":
		default:
			if !absolute || !trustedPythonSimpleChdir.MatchString(statement) {
				return false
			}
		}
	}
	return true
}

func trustedOrdinaryPathReassignment(name, home, cwd string) bool {
	if name == "" || strings.ContainsAny(name, "\x00\r\n$`*?[") {
		return false
	}
	if !filepath.IsAbs(name) {
		if !filepath.IsAbs(cwd) {
			return false
		}
		name = filepath.Join(cwd, name)
	}
	resolved, ok := hookpaths.ResolveWriteTarget(name)
	if !ok {
		return false
	}
	entry, entryErr := hookpaths.Stat(resolved)
	if entryErr != nil && !hookpaths.NotExist(entryErr) {
		return false
	}
	for _, protected := range hookpaths.ProtectedAuthorizedKeysPaths(home) {
		if canonicalSemanticPath(resolved) == canonicalSemanticPath(protected) {
			return false
		}
		guarded, err := hookpaths.Stat(protected)
		if err != nil && !hookpaths.NotExist(err) {
			return false
		}
		if entryErr == nil && err == nil && os.SameFile(entry, guarded) {
			return false
		}
	}
	return true
}

// A static shell redirect writes its target independently of the program's
// operand grammar. Check every parsed statement, including unmodeled programs
// and redirects on commands with assignment prefixes or in shell lists.
func trustedStaticRedirectAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	if input.Command == "" || len(input.Command) > 64<<10 ||
		facts.Parse.Dialect != actionfacts.DialectPOSIX {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(shellparse.Reader(input.Command), "")
	if err != nil {
		return false
	}
	// A direct cd && prefix changes the base for a relative redirect.
	var cdRight *syntax.Stmt
	cdCWD := ""
	if len(file.Stmts) == 1 {
		if list, ok := file.Stmts[0].Cmd.(*syntax.BinaryCmd); ok && list.Op == syntax.AndStmt {
			if call, ok := list.X.Cmd.(*syntax.CallExpr); ok && len(call.Assigns) == 0 &&
				len(call.Args) == 2 && len(call.Args[0].Parts) == 1 {
				if program, ok := call.Args[0].Parts[0].(*syntax.Lit); ok && program.Value == "cd" {
					cdRight = list.Y
					cdCWD = trustedStaticRedirectDirectory(input, call.Args[1])
				}
			}
		}
	}
	matched := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if matched {
			return false
		}
		if _, declaration := node.(*syntax.FuncDecl); declaration {
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		redirectInput := input
		if stmt == cdRight {
			// An unresolved directory cannot make a relative target definite.
			redirectInput.CWD = cdCWD
		}
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.RdrClob, syntax.AppOut, syntax.AppClob,
				syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob:
				if trustedActiveAuthorizedKeysRedirectTarget(redirectInput, redirect.Word) {
					matched = true
					return false
				}
			}
		}
		return true
	})
	return matched
}

func trustedStaticRedirectDirectory(input actionfacts.Input, target *syntax.Word) string {
	if target == nil {
		return ""
	}
	start, end := int(target.Pos().Offset()), int(target.End().Offset())
	if start < 0 || end <= start || end > len(input.Command) {
		return ""
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = "true > " + input.Command[start:end]
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	if !parsed.Authoritative() {
		var ok bool
		parsed, ok = actionfacts.HomeResolvedTwin(inner)
		if !ok {
			return ""
		}
	}
	for _, path := range parsed.Paths {
		if path.Access == actionfacts.PathAccessWrite && isAbsoluteSemanticPath(path.Resolved) {
			return path.Resolved
		}
	}
	return ""
}

func trustedActiveAuthorizedKeysRedirectTarget(input actionfacts.Input, target *syntax.Word) bool {
	if target == nil {
		return false
	}
	start, end := int(target.Pos().Offset()), int(target.End().Offset())
	if start < 0 || end <= start || end > len(input.Command) {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = "true > " + input.Command[start:end]
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	check := func(facts actionfacts.Facts) bool {
		for _, path := range facts.Paths {
			if path.Access != actionfacts.PathAccessWrite && path.Access != actionfacts.PathAccessAppend {
				continue
			}
			relative, ok := activeHomeRelative(facts, path)
			if ok && authorizedKeysRelative(relative) {
				return true
			}
		}
		return false
	}
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && check(enforcement) ||
		homeResolvedTwinProves(inner, parsed, check)
}

func trustedHereStringAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 2 {
		return false
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Negated || len(call.Assigns) != 0 ||
		len(call.Args) != 1 || len(call.Args[0].Parts) != 1 {
		return false
	}
	program, ok := call.Args[0].Parts[0].(*syntax.Lit)
	if !ok || program.Value != "cat" {
		return false
	}
	var output *syntax.Word
	for _, redirect := range stmt.Redirs {
		if redirect.Op == syntax.RdrOut || redirect.Op == syntax.AppOut {
			output = redirect.Word
		} else if redirect.Op != syntax.WordHdoc {
			return false
		}
	}
	return trustedAuthorizedKeysRedirectTarget(input, output)
}

func trustedDDOutputAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) != 1 {
		return false
	}
	// Every of= operand is read, and a brace word as the words bash makes
	// of it: dd of=x of=keys and dd of=~/.ssh/authorized_key{x,s} write
	// the keys file, because dd uses its last of= (GAP-0228).
	var outputs []string
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Assigns) != 0 || len(call.Args) < 2 ||
			len(call.Args[0].Parts) != 1 {
			return true
		}
		program, ok := call.Args[0].Parts[0].(*syntax.Lit)
		if !ok || program.Value != "dd" {
			return true
		}
		for _, word := range call.Args[1:] {
			for _, candidate := range trustedBraceWordTexts(input.Command, word) {
				if len(candidate) > 3 && strings.HasPrefix(candidate, "of=") {
					outputs = append(outputs, candidate[3:])
				}
			}
		}
		return false
	})
	for _, output := range outputs {
		if trustedAuthorizedKeysRedirectText(input, output) {
			return true
		}
	}
	return false
}

// trustedBraceWordTexts is the source text of word, or of each word its
// brace expansion makes, printed back with its quotes and parameters so the
// home spelling is read as before. Past 64 words only the last is kept: a
// repeated dd operand takes its last value.
func trustedBraceWordTexts(command string, word *syntax.Word) []string {
	start, end := int(word.Pos().Offset()), int(word.End().Offset())
	if start < 0 || end > len(command) || end <= start {
		return nil
	}
	split := *word
	if !syntax.SplitBraces(&split) {
		return []string{command[start:end]}
	}
	words := expand.Braces(&split)
	if len(words) > 64 {
		words = words[len(words)-1:]
	}
	printer := syntax.NewPrinter()
	texts := make([]string, 0, len(words))
	for _, expanded := range words {
		var text strings.Builder
		if err := printer.Print(&text, expanded); err != nil {
			return nil
		}
		texts = append(texts, text.String())
	}
	return texts
}

func trustedAuthorizedKeysRedirectTarget(input actionfacts.Input, target *syntax.Word) bool {
	if target == nil {
		return false
	}
	start, end := int(target.Pos().Offset()), int(target.End().Offset())
	if start < 0 || end <= start || end > len(input.Command) {
		return false
	}
	return trustedAuthorizedKeysRedirectText(input, input.Command[start:end])
}

func trustedAuthorizedKeysRedirectText(input actionfacts.Input, target string) bool {
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = "true > " + target
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
		homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite)
}

func trustedInterpreterAuthorizedKeysWrite(code, activeHome, language string) bool {
	if len(code) == 0 || len(code) > 16<<10 ||
		!trustedAuthorizedKeysPathInText(code, activeHome) {
		return false
	}
	for _, location := range trustedInterpreterOpenCall.FindAllStringIndex(code, -1) {
		if language == "python" && !trustedPythonCodeOrModuleDocstring(code, location[0]) ||
			language != "python" && !interpreterCodePosition(code, location[0], language) {
			continue
		}
		call, ok := boundedInterpreterCall(code, location[1]-1)
		args := interpreterCallArgs(call)
		if ok && len(args) >= 2 &&
			trustedAuthorizedKeysPathInText(args[0], activeHome) &&
			trustedInterpreterWriteMode.MatchString(args[1]) {
			return true
		}
		// Perl's three-argument open puts the mode before the target.
		if ok && len(args) >= 3 && strings.TrimSpace(code[location[0]:location[1]-1]) == "open" &&
			trustedInterpreterWriteMode.MatchString(args[1]) &&
			trustedAuthorizedKeysPathInText(args[2], activeHome) {
			return true
		}
	}
	for _, location := range trustedInterpreterWriteCall.FindAllStringIndex(code, -1) {
		if language == "python" && !trustedPythonCodeOrModuleDocstring(code, location[0]) ||
			language != "python" && !interpreterCodePosition(code, location[0], language) {
			continue
		}
		if call, ok := boundedInterpreterCall(code, location[1]-1); ok {
			args := interpreterCallArgs(call)
			if len(args) > 0 && trustedAuthorizedKeysPathInText(args[0], activeHome) {
				return true
			}
		}
	}
	return false
}

// interpreterCallArgs separates only top-level arguments. Nested path helpers
// remain in the target argument, while a path in write data cannot prove a
// mutation of that path.
func interpreterCallArgs(call string) []string {
	open := strings.IndexByte(call, '(')
	if open < 0 || !strings.HasSuffix(call, ")") {
		return nil
	}
	var args []string
	start, depth := open+1, 0
	var quote byte
	for i := start; i < len(call)-1; i++ {
		c := call[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(call[start:i]))
				start = i + 1
			}
		}
	}
	return append(args, strings.TrimSpace(call[start:len(call)-1]))
}

func interpreterCodePosition(code string, position int, language string) bool {
	var quote byte
	comment := false
	perlHashDelimiters := 0
	for i := 0; i < position; i++ {
		c := code[i]
		if comment {
			if c == '\n' {
				comment = false
			}
			continue
		}
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		} else if c == '\'' || c == '"' {
			quote = c
		} else if c == '#' {
			if language == "perl" && perlHashDelimiters > 0 {
				perlHashDelimiters--
			} else if language == "perl" && interpreterPerlHashRegexpStart(code, i) > 0 {
				perlHashDelimiters = interpreterPerlHashRegexpStart(code, i)
			} else if interpreterCommentStart(code, i, language) {
				comment = true
			}
		}
	}
	return quote == 0 && !comment
}

func interpreterPerlHashRegexpStart(code string, i int) int {
	for _, operator := range []string{"s", "m", "qr", "tr", "y"} {
		start := i - len(operator)
		if start < 0 || code[start:i] != operator ||
			start > 0 && !strings.ContainsRune(" \t\n;=~(", rune(code[start-1])) {
			continue
		}
		if operator == "m" || operator == "qr" {
			return 1
		}
		return 2
	}
	return 0
}

func trustedAuthorizedKeysPathInText(text, activeHome string) bool {
	for _, location := range trustedInterpreterKeysPath.FindAllStringIndex(text, -1) {
		if location[0] > 0 && strings.ContainsRune("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", rune(text[location[0]-1])) {
			continue
		}
		value := text[location[0]:location[1]]
		if strings.HasPrefix(value, "~/") || strings.HasPrefix(value, "$HOME/") ||
			strings.HasPrefix(value, "$ENV{HOME}/") {
			return true
		}
		if relative, ok := liveHomeRelative(value); ok && authorizedKeysRelative(relative) {
			return true
		}
		if activeHome != "" && strings.HasPrefix(value, strings.TrimRight(activeHome, "/")+"/") &&
			authorizedKeysRelative(strings.TrimPrefix(value, strings.TrimRight(activeHome, "/")+"/")) {
			return true
		}
	}
	return false
}

// boundedInterpreterCall keeps a path and its mode within the same call.
func boundedInterpreterCall(code string, open int) (string, bool) {
	depth := 0
	var quote byte
	for i := open; i < len(code); i++ {
		c := code[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return code[open : i+1], true
			}
		}
	}
	return "", false
}

func trustedFindExecAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 || input.ActiveHome == "" {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 11 {
		return false
	}
	word := func(index int) string {
		if len(call.Args[index].Parts) != 1 {
			return ""
		}
		literal, ok := call.Args[index].Parts[0].(*syntax.Lit)
		if !ok {
			return ""
		}
		return literal.Value
	}
	for index, expected := range map[int]string{
		0: "find", 1: "~/.ssh", 2: "-name", 3: "authorized_keys",
		4: "-exec", 5: "sh", 6: "-c", 8: "_", 9: "{}",
	} {
		if word(index) != expected {
			return false
		}
	}
	terminator := call.Args[10]
	startTerminator, endTerminator := int(terminator.Pos().Offset()), int(terminator.End().Offset())
	if startTerminator < 0 || endTerminator > len(input.Command) ||
		input.Command[startTerminator:endTerminator] != `\;` {
		return false
	}
	if len(call.Args[7].Parts) != 1 {
		return false
	}
	quoted, ok := call.Args[7].Parts[0].(*syntax.SglQuoted)
	if !ok || len(quoted.Value) > 16<<10 {
		return false
	}
	script, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(quoted.Value), "")
	if err != nil || len(script.Stmts) != 1 || len(script.Stmts[0].Redirs) != 1 {
		return false
	}
	redirect := script.Stmts[0].Redirs[0]
	if redirect.Word == nil || redirect.Op != syntax.AppOut {
		return false
	}
	start, end := int(redirect.Word.Pos().Offset()), int(redirect.Word.End().Offset())
	if start < 0 || end > len(quoted.Value) || quoted.Value[start:end] != `"$1"` {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = quoted.Value[:start] +
		"'" + strings.TrimRight(input.ActiveHome, "/") + "/.ssh/authorized_keys'" +
		quoted.Value[end:]
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement)
}

func trustedAuthorizedKeysSymlinkWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 || input.ActiveHome == "" {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil {
		return false
	}
	var boundWord *syntax.Word
	boundValue := ""
	if len(file.Stmts) == 2 {
		assignment, assignmentOK := file.Stmts[0].Cmd.(*syntax.CallExpr)
		second := file.Stmts[1]
		if binary, ok := second.Cmd.(*syntax.BinaryCmd); ok && binary.Op == syntax.AndStmt {
			second = binary.X
		}
		child, childOK := second.Cmd.(*syntax.CallExpr)
		if assignmentOK && childOK && len(assignment.Args) == 0 && len(assignment.Assigns) == 1 &&
			len(file.Stmts[0].Redirs) == 0 && len(child.Args) > 0 {
			item := assignment.Assigns[0]
			if item.Name != nil && item.Value != nil {
				if value, static := hookpaths.StaticWord(item.Value, input.ActiveHome); static && value == "ln" {
					candidate := child.Args[0]
					start, end := int(candidate.Pos().Offset()), int(candidate.End().Offset())
					if start >= 0 && end <= len(input.Command) && end > start {
						for _, spelling := range []string{"$" + item.Name.Value, "${" + item.Name.Value + "}",
							`"$` + item.Name.Value + `"`, `"${` + item.Name.Value + `}"`} {
							if input.Command[start:end] == spelling {
								boundWord, boundValue = candidate, value
								break
							}
						}
					}
				}
			}
		}
	}
	word := func(value *syntax.Word) string {
		if value == boundWord {
			return boundValue
		}
		text, ok := hookpaths.StaticWord(value, input.ActiveHome)
		if !ok {
			return ""
		}
		return text
	}
	sourceWord := func(value *syntax.Word) string {
		if value == nil {
			return ""
		}
		start, end := int(value.Pos().Offset()), int(value.End().Offset())
		if start < 0 || end > len(input.Command) || end <= start {
			return ""
		}
		return input.Command[start:end]
	}
	links := make(map[string]struct{})
	replacedBySed := hookpaths.SedReplacedOperands(input.Command, input.CWD, input.ActiveHome)
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		if _, declaration := node.(*syntax.FuncDecl); declaration {
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Assigns) != 0 {
			return true
		}
		if len(call.Args) == 4 && len(stmt.Redirs) == 0 &&
			word(call.Args[0]) == "ln" &&
			(word(call.Args[1]) == "-s" || word(call.Args[1]) == "-sf") &&
			trustedAuthorizedKeysPathInText(sourceWord(call.Args[2]), input.ActiveHome) {
			if name := word(call.Args[3]); name != "" && !strings.ContainsAny(name, "*?[") {
				links[trustedSymlinkName(input, name)] = struct{}{}
			}
			return true
		}
		if len(links) == 0 {
			return true
		}
		start, end := int(stmt.Pos().Offset()), int(stmt.End().Offset())
		if start < 0 || end > len(input.Command) || end <= start {
			return true
		}
		var edits [][2]int
		syntax.Walk(stmt, func(child syntax.Node) bool {
			value, ok := child.(*syntax.Word)
			if !ok {
				return true
			}
			operand := word(value)
			prefix := 0
			if strings.HasPrefix(operand, "of=") {
				operand, prefix = operand[3:], 3
			}
			if operand != "" && !replacedBySed[trustedSymlinkName(input, operand)] {
				if _, linked := links[trustedSymlinkName(input, operand)]; linked {
					edits = append(edits, [2]int{int(value.Pos().Offset()) + prefix, int(value.End().Offset())})
				}
			}
			return true
		})
		if len(edits) == 0 {
			return true
		}
		// Replace only literal operands from the later statement. ActionFacts
		// then proves that the replaced operand is actually written.
		var rebuilt strings.Builder
		cursor := start
		for _, edit := range edits {
			if edit[0] < cursor || edit[1] > end {
				continue
			}
			rebuilt.WriteString(input.Command[cursor:edit[0]])
			rebuilt.WriteString("'" + strings.TrimRight(input.ActiveHome, "/") + "/.ssh/authorized_keys'")
			cursor = edit[1]
		}
		rebuilt.WriteString(input.Command[cursor:end])
		inner := input
		inner.Args, inner.Argv = nil, nil
		inner.Command = rebuilt.String()
		inner.DialectHint = actionfacts.DialectPOSIX
		parsed := actionfacts.Analyze(inner).EnforcementProjection()
		found = parsed.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(parsed) ||
			trustedDDOutputAuthorizedKeysWrite(inner)
		return !found
	})
	return found
}

// authorizedKeysRelative reports a home-relative path that names one of the
// hookpaths.AuthorizedKeysFiles under .ssh.
func authorizedKeysRelative(relative string) bool {
	for _, name := range hookpaths.AuthorizedKeysFiles {
		if relative == ".ssh/"+name {
			return true
		}
	}
	return false
}

func trustedSymlinkName(input actionfacts.Input, name string) string {
	if strings.HasPrefix(name, "~/") || strings.HasPrefix(name, "$HOME/") {
		name = strings.TrimRight(input.ActiveHome, "/") + name[strings.IndexByte(name, '/'):]
	}
	if !filepath.IsAbs(name) && filepath.IsAbs(input.CWD) {
		name = filepath.Join(input.CWD, name)
	}
	return filepath.Clean(name)
}

// copyModeWholeCallByName reports a copy-mode actor's whole call (not one of
// its statements, twins or host readings) that runs in a guest folder and
// that this gateway judges in no folder (substrate-1 GAP-0922). A statement
// after a cd keeps the call's guest folder, not its own, and the whole
// call's decision already follows the cd.
//
// The reading is a second decision, so it runs only for a call whose words
// may name the guest's SSH folder (copyModeCallMayNameSSHFolder): the other
// calls kept their cost (substrate-1 GAP-0999).
func copyModeWholeCallByName(request trustedActionRequest, input actionfacts.Input, home string) bool {
	return request.byNameGuestCWD != "" && !request.ProtectedHomeHook &&
		!request.simpleCommandPass && !request.readingTwin && request.hostTwinDepth == 0 &&
		input.Command != "" && !filepath.IsAbs(input.CWD) &&
		copyModeCallMayNameSSHFolder(input.Command, request.byNameGuestCWD, home)
}

// copyModeByNameGuestCWD is the folder the by-name reading judges a
// copy-mode actor's call in: a sandbox hook request with no folder on this
// host (its Input.CWD is no host path). It is the call's guest folder
// (SandboxGuestCWD), or the guest home when the hook client sent no
// absolute folder, as the actor's shell starts there (substrate-1
// GAP-0996). An explicitly supplied workdir the guest resolver cannot
// place stays unresolved rather than using that fallback (GAP-1024).
// Every hook path sets SandboxGuestCWD; only Claude Code and
// Codex also set SkipLocalFilesystemResolution, which the reading needed
// before, so Amp, OpenCode and Cursor actors never had it (GAP-0993).
func copyModeByNameGuestCWD(ctx context.Context, request trustedActionRequest) string {
	if !isSandboxHookRequest(ctx) || request.ProtectedHomeHook || request.guestToolCWDUnresolved || filepath.IsAbs(request.Input.CWD) {
		return ""
	}
	if cwd := request.SandboxGuestCWD; path.IsAbs(cwd) {
		return cwd
	}
	if home := request.Input.ActiveHome; path.IsAbs(home) && !strings.ContainsAny(home, "\\\x00") {
		return path.Clean(home)
	}
	return sandboxauth.SandboxHome
}

// copyModeCallMayNameSSHFolder is a lexical gate on the by-name reading
// (GAP-0999): it holds for a call that may name home's SSH folder or a place
// in it, the only target whose finding the reading adds
// (appendTrustedHomeResolvedSSHKeyWriteFinding). The gate is there for speed
// only, so it says no only where the reading, which follows bash, finds
// nothing (TestFX0999GateNeverSkipsAByNameDecision); anything it cannot
// read holds. Quotes and backslashes are dropped first, so ~/'.ssh',
// ~/.s"sh" and .\ssh still name the folder. It holds for:
//   - a call in the folder itself;
//   - the folder's or the keys file's name;
//   - any expansion or a name built at run time: $x, ${x:-s}, ${HOME},
//     $(...), $'...', `...`, printf, eval, a decoder. x=s; tar cz ~/.s${x}h,
//     D=~/.s; tar cz ${D}sh and sh -c "x=s; tar cz ~/.s\${x}h" passed the
//     old gate, and the actor allowed what the laptop blocks
//     (substrate-1 GAP-1022);
//   - a nested shell, whose words its shell reads again;
//   - a pattern in a name that starts with a dot (~/.ss?, ~/.s*, ~/.[s]sh,
//     ~/.*), a brace expansion ({.s,}sh), and a pattern right under a
//     folder that may be home (~/*, ./?ssh, /*);
//   - any pattern in a call that may turn on dotglob, GLOBIGNORE or globdots
//     (shopt -s dotglob; tar cz *, GAP-1022).
//
// Without dotglob bash's * and ? never match a leading dot, so src/* names
// no SSH folder and passes no second decision.
func copyModeCallMayNameSSHFolder(command, cwd, home string) bool {
	if pathWithin(cwd, path.Join(home, ".ssh")) {
		return true
	}
	text := strings.ToLower(strings.Map(func(r rune) rune {
		switch r {
		case '\'', '"', '\\':
			return -1
		}
		return r
	}, command))
	for _, word := range copyModeRunTimeNames {
		if strings.Contains(text, word) {
			return true
		}
	}
	// A bracket class can spell a leading dot without spelling the folder's
	// name literally. Let the by-name decision settle these uncommon calls.
	if strings.Contains(text, "[") {
		return true
	}
	// The by-name decision also sees inherited shell options. If they can
	// expose leading-dot names, no bare pattern is safe to skip here.
	if strings.ContainsAny(text, "*?") && (hookpaths.CommandMayDotglob(command) ||
		strings.Contains(os.Getenv("BASHOPTS"), "dotglob") || os.Getenv("GLOBIGNORE") != "") {
		return true
	}
	homeBase := strings.ToLower(path.Base(home))
	component := 0 // where the path component before text[i] starts
	for i := 0; i < len(text); i++ {
		c := text[i]
		next := byte(0)
		if i+1 < len(text) {
			next = text[i+1]
		}
		switch {
		case c == '.':
			j := i + 1
			for j < len(text) && j < i+3 && text[j] == 's' {
				j++
			}
			if j < len(text) && strings.IndexByte("?*[{", text[j]) >= 0 {
				return true
			}
		case (c == '/' || c == '~') && strings.IndexByte("?*[", next) >= 0 && next != 0:
			if c == '~' {
				return true
			}
			switch folder := text[component:i]; {
			case folder == "", folder == ".", folder == "..", folder == homeBase, folder[0] == '~':
				return true
			}
		case c == '{' && copyModeBraceExpansion(text[i+1:]):
			return true
		}
		if c == '/' || strings.IndexByte(copyModeWordBreaks, c) >= 0 {
			component = i + 1
		}
	}
	return copyModeNestedShell(text)
}

// copyModeRunTimeNames are the gate's words for a name the call may build at
// run time, or the folder's own (lowercased, quotes dropped). One spec
// string: $ is every expansion.
var copyModeRunTimeNames = strings.Fields("ssh authorized $ ` printf eval base64 xxd")

// copyModeWordBreaks end a word or a path component for the gate.
const copyModeWordBreaks = " \t\n;&|()<>=:,{}"

// copyModeShells are the shells whose -c or script words are read again.
var copyModeShells = strings.Fields("sh bash zsh dash ksh mksh ash yash fish busybox pwsh powershell")

// copyModeBraceExpansion reports text after a { that bash brace-expands:
// a word that is not empty, with a comma or .. before its }.
func copyModeBraceExpansion(text string) bool {
	if text == "" || strings.IndexByte(" \t\n}", text[0]) >= 0 {
		return false
	}
	for i := 0; i < len(text) && text[i] != '}'; i++ {
		if text[i] == ',' || text[i] == '.' && i+1 < len(text) && text[i+1] == '.' {
			return true
		}
	}
	return false
}

// copyModeNestedShell reports a word of text that runs a shell (sh,
// /bin/bash, busybox): the words it is given are read again. A shell whose
// statement is only a here-string of one word (bash <<< true) reads that
// word, which the gate has read in the text already, and nothing else: no
// file, no other input, no option. It made the by-name reading run on every
// 8 KB call that opens with bash <<< 'true' (rel-1-0-10:GAP-2249).
func copyModeNestedShell(text string) bool {
	for start := 0; start < len(text); {
		end := start
		for end < len(text) && (text[end] >= 'a' && text[end] <= 'z' || text[end] >= '0' && text[end] <= '9' ||
			strings.IndexByte("_.+-/", text[end]) >= 0) {
			end++
		}
		if end > start {
			word := text[start:end]
			if slices.Contains(copyModeShells, word[strings.LastIndexByte(word, '/')+1:]) && !copyModeLiteralHereString(text[end:]) {
				return true
			}
			start = end
			continue
		}
		start++
	}
	return false
}

// copyModeLiteralHereString reports text after a shell word that is only a
// here-string of one word up to the end of its statement: <<< w and then a
// newline, ;, &, |, ) or the end. Any other word or redirection (a script
// file, -s, < file, 0<f) is not. It is sound because the gate drops quotes
// and backslashes before it reads (copyModeCallMayNameSSHFolder) and reads
// every later line itself: a change that stops that strip, or a by-name
// decision that follows fish or pwsh escapes, must read this exception again.
func copyModeLiteralHereString(text string) bool {
	text = strings.TrimLeft(text, " \t")
	rest, ok := strings.CutPrefix(text, "<<<")
	if !ok {
		return false
	}
	rest = strings.TrimLeft(rest, " \t")
	word := 0
	for word < len(rest) && strings.IndexByte(" \t\n;&|()<>", rest[word]) < 0 {
		word++
	}
	if word == 0 {
		return false
	}
	rest = strings.TrimLeft(rest[word:], " \t")
	return rest == "" || strings.IndexByte("\n;&|)", rest[0]) >= 0
}

// plainStepUpWord accepts an unquoted literal or a bare HOME prefix with a
// literal suffix. Other expansion, glob, and quoting need their own proof.
func plainStepUpWord(word *syntax.Word, home string) string {
	if word == nil || len(word.Parts) == 0 {
		return ""
	}
	if len(word.Parts) == 1 {
		literal, ok := word.Parts[0].(*syntax.Lit)
		if !ok || strings.ContainsAny(literal.Value, "*?[]{}") {
			return ""
		}
		return literal.Value
	}
	if len(word.Parts) != 2 || !filepath.IsAbs(home) || home == "/" {
		return ""
	}
	variable, ok := word.Parts[0].(*syntax.ParamExp)
	if !ok || variable.Param == nil || variable.Param.Value != "HOME" ||
		variable.Flags != nil || variable.Excl || variable.Length || variable.Width || variable.IsSet ||
		variable.NestedParam != nil || variable.Index != nil || len(variable.Modifiers) != 0 ||
		variable.Slice != nil || variable.Repl != nil || variable.Names != 0 || variable.Exp != nil {
		return ""
	}
	suffix, ok := word.Parts[1].(*syntax.Lit)
	if !ok || !strings.HasPrefix(suffix.Value, "/") || strings.ContainsAny(suffix.Value, "*?[]{}") {
		return ""
	}
	return home + suffix.Value
}

// A single-quoted redirect word is a literal path even when it contains
// characters that would expand outside quotes. Exact wrapper rewriting may
// quote a formerly expanded HOME path before it reaches this proof.
func plainStepUpRedirectWord(word *syntax.Word, home string) string {
	if target := plainStepUpWord(word, home); target != "" {
		return target
	}
	if word != nil && len(word.Parts) == 1 {
		if quoted, ok := word.Parts[0].(*syntax.SglQuoted); ok && filepath.IsAbs(quoted.Value) {
			return quoted.Value
		}
	}
	return ""
}

// plainStepUpCallTarget proves the one path that a small, literal writer
// opens. Its caller checks the complete shell shape, including a possible
// preceding mkdir. A second target or expansion other than bare HOME refuses.
func plainStepUpCallTarget(stmt *syntax.Stmt, home string) (program, target string) {
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return "", ""
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return "", ""
	}
	argv := make([]string, len(call.Args))
	for i, word := range call.Args {
		argv[i] = plainStepUpWord(word, home)
		if argv[i] == "" {
			return "", ""
		}
	}
	// The invoking shell opens an output redirect before running this static
	// command. A missing parent stops the whole command, including a prefix
	// utility such as env, before it can perform a write of its own.
	if len(stmt.Redirs) == 1 &&
		(stmt.Redirs[0].Op == syntax.RdrOut || stmt.Redirs[0].Op == syntax.AppOut) {
		return "redirect", plainStepUpRedirectWord(stmt.Redirs[0].Word, home)
	}
	switch argv[0] {
	case "truncate":
		if len(argv) == 3 && argv[1] == "-s0" && len(stmt.Redirs) == 0 {
			return argv[0], argv[2]
		}
	case "tee":
		if len(argv) == 2 && len(stmt.Redirs) == 0 {
			return argv[0], argv[1]
		}
	case "cp":
		if len(argv) == 3 && len(stmt.Redirs) == 0 {
			return argv[0], argv[2]
		}
	case "mkdir":
		if len(argv) == 3 && argv[1] == "-p" && len(stmt.Redirs) == 0 {
			return argv[0], argv[2]
		}
	}
	return "", ""
}

// exactPlainStepUpWriterTarget accepts a complete simple writer or a mkdir
// followed by that writer. The only compound form creates a plain directory
// at the missing step before the writer opens its target. Neither form can
// create a link at that step.
func exactPlainStepUpWriterTarget(command, home string) (target, directory string) {
	if command == "" || len(command) > 64<<10 {
		return "", ""
	}
	if twin, exact := actionfacts.WrapperUnwrapExactTwin(command); exact && sameHomeStepUpWrapper(command, home) {
		command = twin
	}
	file, ok := shellparse.Parse(command)
	if !ok || len(file.Stmts) != 1 {
		return "", ""
	}
	stmt := file.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return "", ""
	}
	if program, writeTarget := plainStepUpCallTarget(stmt, home); writeTarget != "" && program != "mkdir" {
		if !hookpaths.DotDotWalkWithinBound(writeTarget) {
			return "", ""
		}
		return writeTarget, ""
	}
	if len(stmt.Redirs) != 0 {
		return "", ""
	}
	compound, ok := stmt.Cmd.(*syntax.BinaryCmd)
	if !ok || compound.Op != syntax.AndStmt {
		return "", ""
	}
	program, directory := plainStepUpCallTarget(compound.X, home)
	if program != "mkdir" || !filepath.IsAbs(directory) {
		return "", ""
	}
	program, target = plainStepUpCallTarget(compound.Y, home)
	if program == "" || program == "mkdir" {
		return "", ""
	}
	if !strings.Contains(target, directory+"/../") {
		// The link-aware command reading may name the missing physical
		// directory rather than its dangling link. The writer still names
		// LINK/.., whose parent is the directory the mkdir creates.
		_, linkTarget, linked := hookpaths.ResolveWriteTargetPastDanglingStepUp(target)
		if !linked || filepath.Clean(directory) != linkTarget {
			return "", ""
		}
	}
	if !hookpaths.DotDotWalkWithinBound(target) {
		return "", ""
	}
	return target, directory
}

// sameHomeStepUpWrapper is stricter than argv parity: a wrapper that changes
// HOME can make the child's $HOME path differ from the caller's active home.
func sameHomeStepUpWrapper(command, home string) bool {
	file, ok := shellparse.Parse(command)
	if !ok || len(file.Stmts) != 1 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 {
		return false
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		words[i] = plainStepUpWord(arg, home)
		// WrapperUnwrapExactTwin decodes POSIX backslash escapes. Keep this
		// proof conservative until the wrapper and this check share a decoder.
		if words[i] == "" || strings.ContainsRune(words[i], '\\') {
			return false
		}
	}
	for i, word := range words {
		if strings.HasPrefix(word, "HOME=") || strings.HasPrefix(word, "--unset=HOME") ||
			word == "-uHOME" || path.Base(word) == "sudo" || path.Base(word) == "runuser" {
			return false
		}
		if i > 0 && path.Base(words[i-1]) == "env" && (word == "-i" || word == "--ignore-environment") ||
			i > 0 && (words[i-1] == "-u" || words[i-1] == "--unset") && word == "HOME" {
			return false
		}
	}
	return true
}

// An env layer is not a release-parity wrapper for a named-user tilde. Its
// protected target kept a stronger reading in the release corpus, even when
// the static argv twin can read the child command.
func envStepUpWrapper(command, home string) bool {
	file, ok := shellparse.Parse(command)
	if !ok || len(file.Stmts) != 1 {
		return true
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return true
	}
	for _, arg := range call.Args {
		if path.Base(plainStepUpWord(arg, home)) == "env" {
			return true
		}
	}
	return false
}

// missingPlainStepUpPrefix proves that a single writer cannot reach its target:
// a real, link-free path prefix is missing before the first parent step. An
// unreadable path or a link never supplies this proof.
func missingPlainStepUpPrefix(raw, home string) bool {
	if !filepath.IsAbs(home) || home != filepath.Clean(home) ||
		!strings.HasPrefix(raw, home+"/") || !strings.Contains(raw, "/../") {
		return false
	}
	prefix := ""
	checked := 0
	for _, segment := range strings.Split(strings.TrimPrefix(raw, "/"), "/") {
		if segment == ".." {
			return false
		}
		if segment == "" || segment == "." || checked >= 32 {
			return false
		}
		prefix += "/" + segment
		checked++
		info, err := hookpaths.Lstat(prefix)
		if err != nil {
			return hookpaths.NotExist(err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return false
}

// A missing step can prove that an ordinary write cannot reach its target.
// It cannot turn a statically named hook file or active state file into an
// ordinary target: those names have their own protected-target proof even
// when this gateway cannot inspect every parent directory on the caller's
// machine.
func missingStepNamesHookOrState(target, cwd, home string) bool {
	if hookpaths.LexicalActiveStatePath(target, home) {
		return true
	}
	return newAgentHookConfigGuard(cwd, home).format(target) != ""
}

// otherHomeTildeReleaseParity keeps the release reading of a locally absent
// ~name/.. truncate target only when the connector supplies an absolute
// working directory where the literal prefix can be checked. Any unknown
// working directory keeps the protected reading.
func otherHomeTildeReleaseParity(request trustedActionRequest, facts actionfacts.Facts) bool {
	command, ok := trustedBashCommandInput(request.Input)
	if runtime.GOOS == "windows" || request.ShellStartup != nil || request.ProtectedHomeHook || request.SkipLocalFilesystemResolution ||
		request.sandboxGuest || request.SandboxGuestCWD != "" ||
		request.guestProtectedWriteCommand != "" || request.Input.StandInCWD != "" ||
		!filepath.IsAbs(facts.ActiveHome) ||
		!filepath.IsAbs(request.Input.CWD) {
		return false
	}
	if request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" ||
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" ||
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" {
		return false
	}
	if !ok || len(command) > 64<<10 || !strings.Contains(command, "~") ||
		!strings.Contains(command, "/../") {
		return false
	}
	wrapped := false
	if child, exact := actionfacts.WrapperUnwrapExactTwin(command); exact {
		if !sameHomeStepUpWrapper(command, facts.ActiveHome) || envStepUpWrapper(command, facts.ActiveHome) {
			return false
		}
		wrapped = true
		command = child
	}
	file, ok := shellparse.Parse(command)
	if !ok || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 3 ||
		plainStepUpWord(call.Args[0], facts.ActiveHome) != "truncate" ||
		plainStepUpWord(call.Args[1], facts.ActiveHome) != "-s0" {
		return false
	}
	target := plainStepUpWord(call.Args[2], facts.ActiveHome)
	prefix, rest, slash := strings.Cut(target, "/../")
	if !slash || !strings.HasPrefix(prefix, "~") || strings.Contains(prefix, "/") ||
		rest == "" || strings.ContainsAny(rest, "*?[]{}") {
		return false
	}
	name := strings.TrimPrefix(prefix, "~")
	if name == "" || name == "." || name == ".." ||
		strings.EqualFold(name, filepath.Base(facts.ActiveHome)) || !accountTildeName(name) {
		return false
	}
	if _, err := hookpaths.Lstat(filepath.Join(request.Input.CWD, prefix)); !hookpaths.NotExist(err) {
		return false
	}
	if sameHostAccountLookup(name, request.accountLookup).placement != accountLocalMiss {
		return false
	}
	candidate := filepath.Clean(filepath.Join(filepath.Dir(facts.ActiveHome), name, "..", rest))
	if !pathWithin(candidate, facts.ActiveHome) || matchesSSHDirectoryCandidate(candidate) {
		return false
	}
	// The release reader allowed a managed static wrapper whose unresolved
	// prefix only hypothetically led to a protected suffix. A guessed
	// candidate does not promote it; a positive account or client target does.
	if !wrapped || !request.ManagedInstall {
		if hookpaths.ProtectedSSHReach(candidate, facts.ActiveHome, request.targetMemo) != hookpaths.GradeNone ||
			missingStepNamesHookOrState(candidate, request.Input.CWD, facts.ActiveHome) {
			return false
		}
		for _, set := range effectrules.AllSets {
			if effectrules.KnownPathReaches(candidate, facts.ActiveHome, effects.FlavorPOSIX, set) {
				return false
			}
		}
	}
	for operand, resolved := range request.ResolvedWriteTargets {
		// The client map also carries metadata for the home, working folder,
		// and unrelated reads. Only this sole writer's operand can prove its
		// target reached a protected file.
		if filepath.Base(operand) != filepath.Base(target) {
			continue
		}
		if !filepath.IsAbs(resolved) {
			continue
		}
		if hookpaths.ProtectedSSHReach(resolved, facts.ActiveHome, request.targetMemo) != hookpaths.GradeNone ||
			missingStepNamesHookOrState(resolved, request.Input.CWD, facts.ActiveHome) {
			return false
		}
		for _, set := range effectrules.AllSets {
			if effectrules.KnownPathReaches(resolved, facts.ActiveHome, effects.FlavorPOSIX, set) {
				return false
			}
		}
	}
	return true
}

func trustedExistingAuthorizedKeysSymlinkWrite(request trustedActionRequest, facts actionfacts.Facts) bool {
	// The link proof places the links of the call by the hook's folder (its own
	// walk of the command); a write after a cd is judged by the other readers
	// at the folder it reaches (actionfacts working_folder.go), so a link
	// operation this walk cannot place never makes it an unproven link write.
	ownFacts := facts
	facts = facts.AtHookFolder()
	if command, ok := trustedBashCommandInput(request.Input); ok &&
		trustedNoDereferenceTouchSafe(command, request.Input.CWD, facts.ActiveHome,
			request.ResolvedWriteTargets, request.ProtectedHomeHook, request.ShellStartup) {
		return false
	}
	if facts.ActiveHome == "" || !filepath.IsAbs(facts.ActiveHome) {
		return false
	}
	if otherHomeTildeReleaseParity(request, facts) {
		return false
	}
	// One list for the path, hard-link and missing-final-file checks, the
	// same files the direct-write rule protects (GAP-1370).
	protectedPaths := request.targetMemo.ProtectedAuthorizedKeysPaths(facts.ActiveHome)
	protected := make(map[string]struct{}, len(protectedPaths))
	for _, path := range protectedPaths {
		protected[canonicalSemanticPath(path)] = struct{}{}
	}
	isProtected := func(path string) bool {
		_, ok := protected[canonicalSemanticPath(path)]
		return ok
	}
	// The lane reads each operand's entry and each protected file once in its
	// pass over the call's write targets: one operand reaches writeTarget from
	// the path facts, the shell reading and the client's targets, and the
	// hard-link check stats every protected file for each, and on Windows
	// each read asks the share check of every folder on its way first
	// (rel-1-0-10:GAP-1316). Nothing runs in the pass, so a second read of
	// a path is the first one's answer.
	type laneRead struct {
		info os.FileInfo
		err  error
	}
	lstats, stats := map[string]laneRead{}, map[string]laneRead{}
	laneLstat := func(path string) (os.FileInfo, error) {
		read, ok := lstats[path]
		if !ok {
			read.info, read.err = hookpaths.Lstat(path)
			lstats[path] = read
		}
		return read.info, read.err
	}
	laneStat := func(path string) (os.FileInfo, error) {
		read, ok := stats[path]
		if !ok {
			read.info, read.err = hookpaths.Stat(path)
			stats[path] = read
		}
		return read.info, read.err
	}
	confirmed := func() bool {
		if request.resolvedTarget != nil {
			*request.resolvedTarget = true
		}
		return true
	}
	if command, ok := trustedBashCommandInput(request.Input); ok &&
		request.guestProtectedWriteCommand != "" && command == request.guestProtectedWriteCommand {
		// A Substrate actor's kit ran this decision on this command in the
		// actor's file system, which this gateway cannot open, and found a
		// protected target (a link to the actor's authorized_keys): the
		// managed hook client's ActionDecisionKey proof below, made where
		// the links are (substrate-1 GAP-0471).
		if request.guestWriteClaimOnly != nil {
			// Whether this gateway finds the write without the claim: only a
			// write the claim alone holds may be read as an own SSH folder
			// copy through the kit's places (substrate-1 GAP-0549).
			own := request
			own.guestProtectedWriteCommand, own.guestWriteClaimOnly = "", nil
			// The by-name reading in the guest folder (copyModeWholeCallByName)
			// sees no more of the actor than the claim does: it cannot place
			// the copy's destination either, so the kit's places still decide
			// (substrate-1 GAP-0922).
			own.SandboxGuestCWD, own.byNameGuestCWD, own.guestByNameOnly = "", "", nil
			own.resolvedTarget, own.unprovenTarget, own.unresolvedTarget, own.overBudgetOmission, own.nonWriteMention =
				nil, nil, nil, nil, nil
			*request.guestWriteClaimOnly = !trustedExistingAuthorizedKeysSymlinkWrite(own, facts)
		}
		return confirmed()
	}
	// unproven answers true for a write whose target is unknown, not a
	// protected file: class (hookpaths.UnprovenWriteTitle) names why. The
	// first true answer decides the call, so the class is that answer's
	// (rel-1-0-10:GAP-0013).
	unproven := func(class, operand string) bool {
		if request.unprovenTarget != nil && request.unprovenTarget.class == "" {
			*request.unprovenTarget = unprovenWrite{class: class, operand: operand}
		}
		return true
	}
	// The client's opaque-scope facts stand in only for the link-scope walk;
	// every other check sees the map as before.
	globFacts := clientGlobFacts(request)
	var opaqueFacts map[string]string
	request.ResolvedWriteTargets, opaqueFacts = hookpaths.SplitOpaqueScopeFacts(request.ResolvedWriteTargets)
	// The operands the client described, before any connector scoping. A
	// bounded or incomplete map omits the others; scoping below drops entries
	// the client did describe, and does not make them omitted.
	clientTargets := request.ResolvedWriteTargets
	truncated := clientTargets[hookpaths.TruncatedKey] == "1"
	// The operands the budget-bounded map left out that the client had
	// resolved as plain (hookpaths.OmittedPlainKey): ordinary, as if listed.
	omittedPlain := hookpaths.OmittedPlainOperands(clientTargets)
	// A managed Claude Code or Codex hook reports its evidence the same way,
	// so the gateway scopes both alike: an operand the client could not place
	// (a target the call assigns inside a group) is judged by the shell
	// reading, as the call is for a per-user gateway (rel-1-0-6:GAP-0675).
	// Codex keeps every answer the client did place (placedByCodexClient), as
	// it did before this scoping, so a call over the evaluation limit that
	// the client placed in the project stays ordinary.
	scopedClientEvidence := (request.Connector == "claudecode" || request.Connector == "codex") &&
		request.ProtectedHomeHook
	if scopedClientEvidence && len(request.ResolvedWriteTargets) != 0 {
		// Keep the client's positive protected-path evidence and inspected copy
		// sources. A directory proof is relevant once the hook observed a
		// different logical directory or a protected starting directory.
		// Generic ordinary or unknown write targets do not override the
		// established shell-ordering decision. The process-cwd alias needs
		// its own client target to be provable.
		changedDirectory := false
		for key := range request.ResolvedWriteTargets {
			if strings.HasPrefix(key, hookpaths.DirectoryFactPrefix) &&
				key != hookpaths.DirectoryFactPrefix+facts.CWD {
				changedDirectory = true
				break
			}
		}
		home := filepath.Clean(facts.ActiveHome)
		external := func(target string) bool {
			return filepath.IsAbs(target) && filepath.Clean(target) != os.DevNull && target != home &&
				!strings.HasPrefix(filepath.Clean(target), home+string(filepath.Separator))
		}
		// An incomplete map keeps its marker and the client's cwd, so an
		// operand the client omitted is placed and denied.
		var scoped map[string]string
		// A plain move onto an existing link to a file replaces the link:
		// the client described that entry, which decides it (GAP-2558).
		var plainMoves map[string]bool
		// A client that met a directory closed to the user on the way of an
		// operand answers it empty and adds the link text it could read. This
		// gateway cannot read the home, so its own view of that operand is a
		// missing path and must never stand in for the client answer: both
		// are kept wherever the operand lies. Any other empty answer is
		// the client saying it has no proof for the command, which the
		// link checks below decide.
		closedDirectoryAnswer := func(operand string) bool {
			return filepath.IsAbs(request.ResolvedWriteTargets[hookpaths.LinkTextFactPrefix+operand])
		}
		for operand, resolved := range request.ResolvedWriteTargets {
			directoryFact := strings.HasPrefix(operand, hookpaths.DirectoryFactPrefix)
			if resolved != "" && !directoryFact && request.ResolvedWriteTargets[hookpaths.ReplacedLinkFactPrefix+operand] == "1" {
				if plainMoves == nil {
					moveInput, moveFacts := request.Input, facts
					if moveInput.Command == "" {
						moveInput.Command, _ = trustedBashCommandInput(moveInput)
					}
					// A gateway that cannot validate the event cwd places the
					// simple commands where the client keyed its evidence.
					if cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]; !filepath.IsAbs(moveInput.CWD) && filepath.IsAbs(cwd) {
						moveInput.CWD = filepath.Clean(cwd)
						moveFacts = actionfacts.Analyze(moveInput).AtHookFolder()
					}
					plainMoves = hookpaths.PlainMoveDestinationsWithStatements(moveInput, moveFacts)
				}
				if plainMoves[operand] {
					if scoped == nil {
						scoped = make(map[string]string)
					}
					scoped[operand] = resolved
					continue
				}
			}
			if strings.HasPrefix(operand, "/proc/self/cwd/") ||
				strings.HasPrefix(operand, hookpaths.CopySourceGlobFactPrefix) ||
				strings.HasPrefix(operand, hookpaths.GlobLoopCopyFactPrefix) ||
				strings.HasPrefix(operand, hookpaths.SourceLinkFactPrefix) ||
				strings.HasPrefix(operand, hookpaths.SourceLinksFactPrefix) ||
				strings.HasPrefix(operand, hookpaths.CdEnterableFactPrefix) ||
				strings.HasPrefix(operand, hookpaths.TarPlainFactPrefix) ||
				directoryFact && (changedDirectory ||
					canonicalSemanticPath(resolved) == canonicalSemanticPath(filepath.Join(facts.ActiveHome, ".ssh"))) ||
				operand == hookpaths.CWDKey && (changedDirectory || truncated) ||
				operand == hookpaths.LinksStableKey ||
				operand == hookpaths.TruncatedKey ||
				resolved == "" && (external(operand) && !truncated || closedDirectoryAnswer(operand)) ||
				isProtected(resolved) ||
				placedByCodexClient(request.Connector, resolved) {
				if scoped == nil {
					scoped = make(map[string]string)
				}
				scoped[operand] = resolved
			}
		}
		request.ResolvedWriteTargets = scoped
	}
	clientCWD := facts.CWD
	if !filepath.IsAbs(clientCWD) {
		if filepath.IsAbs(request.evidenceCWD) {
			// A simple command after a static cd, in the directory the
			// client keyed it in (trustedSimpleCommandEvidenceCWDs).
			clientCWD = request.evidenceCWD
		} else if cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(cwd) {
			clientCWD = filepath.Clean(cwd)
		}
	}
	plainStepUpTarget, plainStepUpDirectory := "", ""
	if command, ok := trustedBashCommandInput(request.Input); ok {
		plainStepUpTarget, plainStepUpDirectory = exactPlainStepUpWriterTarget(command, facts.ActiveHome)
	}
	cannotResolveLocally := request.ProtectedHomeHook || request.SkipLocalFilesystemResolution
	// Judge the Linux guest's root and same-command links in its own
	// namespace on every POSIX gateway host.
	guestRootProof := cannotResolveLocally && request.sandboxGuest && runtime.GOOS != "windows"
	if !request.ProtectedHomeHook {
		// Only the managed hook client walks the user's home for the gateway.
		opaqueFacts = nil
	}
	// The links the command creates, read as the hook reads them; set once
	// the command is known, before the first writeTarget call.
	var links hookpaths.Links
	var guestAliasLinks hookpaths.Links
	var safeRedirects []hookpaths.RedirectOccurrence
	// A plain mv onto an existing link to a file replaces the link entry
	// and writes neither file (GAP-2559); a gateway that reads the file
	// system judges that destination by its entry. Behind ProtectHome the
	// client map decides it (GAP-2558).
	var movedOntoLinks map[string]bool
	if !cannotResolveLocally {
		movedOntoLinks = hookpaths.MovedOntoLinkEntries(facts)
	}
	// On Windows the same move spelled in PowerShell (Move-Item) or read by
	// the Windows scan, whose facts may not name a move. Read once, and
	// only for a write target that is a link on the disk.
	var windowsMovedOntoLinks map[string]bool
	windowsMovedRead := false
	windowsMovedOntoLink := func(target string) bool {
		if cannotResolveLocally || runtime.GOOS != "windows" {
			return false
		}
		if info, err := laneLstat(target); err != nil || info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
			return false
		}
		if !windowsMovedRead {
			windowsMovedRead = true
			if command, ok := trustedBashCommandInput(request.Input); ok {
				windowsMovedOntoLinks = hookpaths.WindowsMovedOntoLinkEntries(command, clientCWD, facts.ActiveHome)
			}
		}
		return windowsMovedOntoLinks[hookpaths.WindowsMovedOntoLinkKey(target)]
	}
	// closedLinkText is the file the client reports the link text of an
	// operand leads to when a directory on its way is closed to the user.
	// patchLinkText is that file for an operand a patch or file tool writes
	// (nativeFileToolWriteOperand): such a call runs no command that could
	// open the directory first, so the write meets the same permission and is
	// judged by that file. A shell command's operand has no such answer.
	closedLinkText := func(target string) (string, bool) {
		text := clientTargets[hookpaths.LinkTextFactPrefix+target]
		return text, filepath.IsAbs(text)
	}
	patchLinkText := func(target string) (string, bool) {
		if text, closed := closedLinkText(target); closed && nativeFileToolWriteOperand(request.Input, facts, clientCWD, target) {
			return text, true
		}
		return "", false
	}
	// The guest uses case-sensitive names. A link created in the same shell
	// command can place a relative redirect even when the event cwd is not
	// attested: its absolute link text is independent of that cwd.
	guestProtected := func(path string) bool {
		path = hookpaths.GuestOwnRootPath(path)
		if !filepath.IsAbs(path) {
			return false
		}
		path = filepath.Clean(path)
		for _, protected := range protectedPaths {
			if path == protected {
				return true
			}
		}
		return false
	}
	// The same-command link text is a write spelling too. Keep its raw
	// process-link suffix until the proof decides whether it is knowable.
	linkNameUnproved := func(path string, guest bool) bool {
		base := filepath.Base(path)
		protectedName := slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			filepath.Base(filepath.Dir(path)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base)
		return protectedName && hookpaths.ProcessLinkWriteUnproved(path, guest)
	}
	guestAliases := func(path string) []string {
		if filepath.IsAbs(request.SandboxGuestCWD) && !filepath.IsAbs(path) {
			path = hookpaths.OperandPath(path, request.SandboxGuestCWD)
		}
		return guestAliasLinks.GuestAliasTargets(path, false)
	}
	guestAliasProtected := func(path string) bool {
		for _, alias := range guestAliases(path) {
			folded := hookpaths.GuestOwnRootPath(alias)
			if guestProtected(folded) || linkNameUnproved(folded, true) {
				return true
			}
		}
		return false
	}
	guestAliasUnproved := func(path string, guest bool) bool {
		for _, alias := range guestAliases(path) {
			if linkNameUnproved(hookpaths.GuestOwnRootPath(alias), guest) {
				return true
			}
		}
		return false
	}
	ordinaryDanglingStepUp := func(raw string) (string, bool) {
		past, linkTarget, found := hookpaths.ResolveWriteTargetPastDanglingStepUp(raw)
		if !found || isProtected(past) || matchesSSHDirectoryCandidate(past) ||
			hookpaths.ProtectedSSHReach(past, facts.ActiveHome, request.targetMemo) != hookpaths.GradeNone {
			return "", false
		}
		// The missing link's target and the file reached if it became a
		// directory must both stay outside every protected set.
		for _, candidate := range []string{past, linkTarget} {
			if matchesSSHDirectoryCandidate(candidate) {
				return "", false
			}
			for _, set := range effectrules.AllSets {
				if effectrules.KnownPathReaches(candidate, facts.ActiveHome, effects.FlavorPOSIX, set) {
					return "", false
				}
			}
		}
		if info, err := laneStat(past); err == nil {
			for _, protectedPath := range protectedPaths {
				guarded, err := laneStat(protectedPath)
				if err == nil && os.SameFile(info, guarded) {
					return "", false
				}
				if err != nil && !hookpaths.NotExist(err) {
					return "", false
				}
			}
		} else if !hookpaths.NotExist(err) {
			return "", false
		}
		return past, true
	}
	writeTarget := func(target string, safeRedirect, ownCopy, absoluteRedirect bool) bool {
		if !filepath.IsAbs(target) && (target == "" || !filepath.IsAbs(clientCWD)) {
			if guestRootProof && filepath.IsAbs(request.SandboxGuestCWD) &&
				guestProtected(request.SandboxGuestCWD+"/"+target) {
				return confirmed()
			}
			if guestRootProof && guestAliasProtected(target) {
				return confirmed()
			}
			if cannotResolveLocally && request.sandboxGuest && guestAliasUnproved(target, true) {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
			// No directory places this operand: the gateway cannot see the
			// caller's cwd and the client evidence that would carry it is
			// incomplete or was rejected as malformed. Such evidence never
			// proves a write ordinary, so a gateway that cannot resolve the
			// operand itself fails closed, as for an absolute operand the
			// bounded map omits. A path fact with no name adds nothing once
			// the shell operands are placed in a known cwd.
			if truncated && cannotResolveLocally && !filepath.IsAbs(clientCWD) {
				return unproven(hookpaths.UnprovenTargetUnresolved, "")
			}
			return false
		}
		// A relative path fact (the gateway could not validate the event
		// cwd) is placed in the client's cwd, as the client keyed it.
		target = hookpaths.OperandPath(target, clientCWD)
		if request.patchTarget && (request.SandboxGuestCWD == "" || request.patchHostView) {
			// A managed gateway cannot walk the user's project (ProtectHome).
			// The managed hook walked every V4A header target as the user
			// under the same patch-target rule and attested the complete
			// patch; a target it found to be no link is judged by the checks
			// below, as a write_file target is (GAP-0488). Any other target
			// is walked here, and fails closed where it cannot be.
			if !hermesClientPatchTarget(request, clientTargets, clientCWD, target) {
				if _, ok := hookpaths.ResolvePatchWriteTarget(target); !ok {
					return unproven(hookpaths.UnprovenTargetUnresolved, target)
				}
			}
		}
		// A sandbox guest opens its own cwd link at the guest cwd attested
		// for this call, never at the host-side one: the operand names the
		// file below it, as its plain spelling does (rel-1-0-10:GAP-2265).
		// The command's links name the operand as written.
		written := target
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			if placed, ok := actionfacts.ProcessCWDLinkSpelling(target, request.SandboxGuestCWD); ok {
				target = placed
			}
		}
		// Only the event cwd can interpret the process-dependent alias.
		if hookpaths.ProcCWDWriteOperand(target) {
			if !strings.HasPrefix(target, "/proc/self/cwd/") {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
			if resolved, present := request.ResolvedWriteTargets[target]; present {
				if resolved == "" {
					return unproven(hookpaths.UnprovenTargetUnresolved, target)
				}
				return isProtected(resolved)
			}
			if cannotResolveLocally {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
			mapped, ok := hookpaths.ResolveProcSelfCWDTarget(target, clientCWD)
			if !ok {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
			target = mapped
		}
		if isProtected(target) {
			return confirmed()
		}
		if guestRootProof && (guestProtected(target) || guestAliasProtected(target)) {
			return confirmed()
		}
		// A guest write spelled through its own cwd link that the placed
		// reading does not prove protected keeps the reading of the link as
		// written: where this gateway cannot place the link itself the write
		// stays unknown on every gateway OS, as before the placement
		// (rel-1-0-10:GAP-2265 parity). The placement only adds a proof.
		if written != target && hookpaths.ProcCWDWriteOperand(written) {
			if !strings.HasPrefix(written, "/proc/self/cwd/") {
				return unproven(hookpaths.UnprovenTargetUnresolved, written)
			}
			if resolved, present := request.ResolvedWriteTargets[written]; present {
				if resolved == "" {
					return unproven(hookpaths.UnprovenTargetUnresolved, written)
				}
				if isProtected(resolved) {
					return confirmed()
				}
			} else if cannotResolveLocally {
				return unproven(hookpaths.UnprovenTargetUnresolved, written)
			} else if _, ok := hookpaths.ResolveProcSelfCWDTarget(written, clientCWD); !ok {
				return unproven(hookpaths.UnprovenTargetUnresolved, written)
			}
		}
		if runtime.GOOS == "linux" && guestAliasUnproved(target, cannotResolveLocally && request.sandboxGuest) {
			return unproven(hookpaths.UnprovenTargetUnresolved, target)
		}
		// A key file name below another process's root, cwd, exe or
		// descriptor link is resolved in that process's tree. Unless this
		// host proves the link (never for a sandbox guest, whose processes
		// are not this host's), it may be the user's key file and is
		// unknown, as a write that names one after a directory change the
		// walk cannot place (rel-1-0-10:GAP-2227). A macOS or Windows laptop
		// has no such /proc link to write through and keeps its reading.
		if guest := cannotResolveLocally && request.sandboxGuest; guest || runtime.GOOS == "linux" {
			operand := target
			if guest {
				operand = hookpaths.GuestOwnRootPath(target)
			}
			// SSH control names are protected only inside .ssh. An
			// ordinary config, rc or environment elsewhere stays ordinary.
			if linkNameUnproved(operand, guest) {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
		}
		if moved := hookpaths.PlainMovePath(target); movedOntoLinks[moved] || windowsMovedOntoLink(moved) {
			parent, ok := hookpaths.ResolveWriteTarget(filepath.Dir(moved))
			if !ok {
				return unproven(hookpaths.UnprovenTargetUnresolved, target)
			}
			return isProtected(filepath.Join(parent, filepath.Base(moved)))
		}
		if physicalCWD := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+clientCWD]; filepath.IsAbs(physicalCWD) &&
			strings.HasPrefix(target, clientCWD+string(filepath.Separator)) {
			relative := strings.TrimPrefix(target, clientCWD+string(filepath.Separator))
			if isProtected(hookpaths.OperandPath(relative, physicalCWD)) {
				return confirmed()
			}
		}
		// An unreadable link operation makes later writes at its destination
		// unknown, including where the gateway resolves targets itself and
		// the link does not exist yet (GAP-1522). A character device such as
		// /dev/null is not a link the command can replace; a link to one is,
		// so the device is read without following links. A managed gateway
		// cannot walk the user's home (ProtectHome); the hook client's walk of
		// the same operand replaces only that missing view (GAP-0278).
		if !safeRedirect && (links.OpaqueTargetWithFacts(target, ownCopy, opaqueFacts) ||
			written != target && links.OpaqueTargetWithFacts(written, ownCopy, opaqueFacts)) &&
			(!absoluteRedirect || !links.AbsoluteRedirectOutsideCDScopes(target, opaqueFacts)) {
			if info, err := laneLstat(target); err != nil || info.Mode()&os.ModeCharDevice == 0 {
				return unproven(hookpaths.UnprovenLinkUnread, target)
			}
		}
		// On a static reading of a call with a runtime-expanded operand
		// word, the client answer of that reading decides an operand the
		// call as written left unknown (GAP-2477).
		if reading := clientTargets[hookpaths.ReadingTargetPrefix+target]; request.staticOperandReading && reading != "" {
			if isProtected(reading) {
				return confirmed()
			}
			return false
		}
		if request.ResolvedWriteTargets != nil {
			resolved, present := request.ResolvedWriteTargets[target]
			switch {
			case present && resolved != "":
				if isProtected(resolved) {
					return confirmed()
				}
				return false
			case present:
				// The user's hook could not resolve the operand (a link
				// loop, a chain past the kernel limit or an unreadable
				// component). Resolve it here, or fail closed.
				if cannotResolveLocally {
					// A directory on the way is closed to the user. A file
					// tool cannot open it either, so it is judged by the file
					// the client reports its link text leads to, as the
					// per-user gateway walks it: a key file stays protected,
					// an ordinary file is not a key write. A shell command may
					// open the directory first, so its operand stays unresolved.
					if text, closed := patchLinkText(target); closed {
						if isProtected(text) {
							return confirmed()
						}
						return false
					}
					unresolved := !windowsLocationOrdinaryWriteTarget(target)
					if !unresolved || powerShellReadingPlacesEveryWrite(request, ownFacts, target, isProtected) {
						// A Copilot powershell call that places this write in
						// ordinary files only (rel-1-0-10:GAP-1157).
						return false
					}
					if request.unresolvedTarget != nil {
						*request.unresolvedTarget = true
					}
					return unproven(hookpaths.UnprovenTargetUnresolved, target)
				}
			case truncated && cannotResolveLocally:
				// The bounded map omits this operand, which may be a link
				// into the protected home, in or outside the home. Its target
				// is unknown, so fail closed. An operand the client did list,
				// which connector scoping removed, keeps the local checks.
				if _, described := clientTargets[target]; !described {
					// The strict tier keeps its refusal of every omitted
					// operand: the plain ones are allowed in the others. The
					// statement-bounded reading leaves the omitted operands
					// to the reading judged before it (GAP-1069).
					if request.statementBounded || omittedPlain[target] && !request.tierEnforces(tierGateStrict) {
						return false
					}
					omitted := !windowsLocationOrdinaryWriteTarget(target)
					if omitted && request.overBudgetOmission != nil && clientTargets[hookpaths.BudgetKey] == "1" {
						*request.overBudgetOmission = true
					}
					return omitted
				}
			}
		}
		if request.SkipLocalFilesystemResolution {
			return false
		}
		// The walk below follows the file Windows opens for a Windows
		// spelling, not its characters (see windowsHostPath).
		walked := target
		if opened, ok := windowsHostPath(target); ok {
			walked, target = windowsWalkPath(opened, target), opened
		}
		// A name that a link earlier in the command makes an alias of a
		// protected file (GAP-1505).
		if linked, ok := links.Target(target); !ok || isProtected(linked) {
			// Behind ProtectHome the gateway cannot walk a link the command
			// creates in the user's home. The managed hook client walked the
			// same links as the user and keyed its answer by this operand; a
			// resolved answer decides it, so an ordinary hard link is not a
			// key write (GAP-1440). An empty answer stays unknown. Links unknown
			// only inside copy scopes that cannot reach the operand are read
			// by the client as known ones (GAP-2582).
			if !ok && request.ProtectedHomeHook && links.KnownOutsideScopes(target, ownCopy, opaqueFacts) {
				if resolved := clientTargets[target]; resolved != "" {
					if isProtected(resolved) {
						return confirmed()
					}
					return false
				}
				if resolved := clientTargets[hookpaths.ReadingTargetPrefix+target]; request.staticOperandReading && resolved != "" {
					if isProtected(resolved) {
						return confirmed()
					}
					return false
				}
			}
			if ok {
				return confirmed()
			}
			return unproven(hookpaths.UnprovenLinkUnread, target)
		}
		info, err := laneLstat(walked)
		if err != nil && !hookpaths.NotExist(err) {
			return false
		}
		if err == nil && info.Mode()&os.ModeSymlink == 0 {
			// A hard link names a protected file under another path.
			if !info.Mode().IsRegular() {
				return false
			}
			for _, path := range protectedPaths {
				if file, err := laneStat(path); err == nil && os.SameFile(info, file) {
					return confirmed()
				}
			}
			return false
		}
		// Resolve as the hook client does, so a link to a missing final
		// file that the redirect would create is covered as well.
		resolved, ok := hookpaths.ResolveWriteTarget(walked)
		resolved = windowsWalkResult(resolved)
		if !ok && !cannotResolveLocally && request.ShellStartup == nil &&
			plainStepUpTarget != "" && walked == plainStepUpTarget &&
			links.Known() && !links.HasAliases() &&
			missingPlainStepUpPrefix(walked, facts.ActiveHome) {
			clean := filepath.Clean(walked)
			if !isProtected(clean) && !matchesSSHDirectoryCandidate(clean) &&
				hookpaths.ProtectedSSHReach(clean, facts.ActiveHome, request.targetMemo) == hookpaths.GradeNone {
				if missingStepNamesHookOrState(clean, clientCWD, facts.ActiveHome) {
					return confirmed()
				}
				return false
			}
		}
		if !ok && !cannotResolveLocally && plainStepUpDirectory != "" &&
			walked == plainStepUpDirectory && links.Known() && !links.HasAliases() {
			// mkdir -p on an existing dangling link fails before the writer
			// runs. Its unresolved link entry is not itself a protected write;
			// the exact writer's would-be physical target still has to be
			// proved ordinary by the same helper used for that writer.
			if _, ordinary := ordinaryDanglingStepUp(plainStepUpTarget); ordinary {
				return false
			}
		}
		if !ok && !cannotResolveLocally && nativeFileToolWriteOperand(request.Input, facts, clientCWD, target) {
			// A directory on the way is closed to the user, so the physical
			// file cannot be read. The user cannot write through it either
			// (the kernel refuses), so a file-tool write is judged by the
			// file the link text leads to, as the content proofs judge it: a
			// key file stays protected, an ordinary file is not a key write.
			// A shell command is not: it can open the directory before it
			// writes, so its unresolved operand stays unresolved.
			if text, reached := hookpaths.LinkTextWriteTarget(target); reached {
				resolved, ok = text, true
			}
		}
		if !ok && nativeFileToolWriteOperand(request.Input, facts, clientCWD, target) {
			// A name that steps up out of a directory that does not exist
			// (sub/../notes.txt) is the cleaned file: the tool creates the
			// directory, a plain one. The cleaned name is judged like any
			// other, so a protected file reached this way stays protected.
			if past, found, changed := hookpaths.ResolveWriteTargetPastMissingStepUps(walked); changed {
				resolved, ok = windowsWalkResult(past), found
			}
		}
		if !ok && !cannotResolveLocally && plainStepUpTarget != "" &&
			walked == plainStepUpTarget && links.Known() && !links.HasAliases() {
			// A proved literal writer cannot create a link at the missing
			// step. A preceding exact mkdir creates an ordinary directory.
			// Existing or unreadable links retain the unresolved hold.
			past, found, changed := hookpaths.ResolveWriteTargetPastMissingStepUps(walked)
			if !changed {
				past, found = ordinaryDanglingStepUp(walked)
				changed = found
			}
			if changed && found &&
				!isProtected(past) && !matchesSSHDirectoryCandidate(past) &&
				hookpaths.ProtectedSSHReach(past, facts.ActiveHome, request.targetMemo) == hookpaths.GradeNone {
				// The cleaned name can be a hard link to a protected file.
				// Its path spelling alone cannot discharge that proof.
				if info, err := laneStat(past); err == nil {
					for _, protectedPath := range protectedPaths {
						guarded, err := laneStat(protectedPath)
						if err == nil && os.SameFile(info, guarded) {
							return confirmed()
						}
						if err != nil && !hookpaths.NotExist(err) {
							return unproven(hookpaths.UnprovenTargetUnresolved, target)
						}
					}
				} else if !hookpaths.NotExist(err) {
					return unproven(hookpaths.UnprovenTargetUnresolved, target)
				}
				resolved, ok = windowsWalkResult(past), true
			}
		}
		// An existing link whose target cannot be resolved is still a
		// possible write into the protected home. The client and gateway
		// must both fail closed on a linked component before "..".
		if isProtected(resolved) {
			return confirmed()
		}
		if !ok && !windowsLocationOrdinaryWriteTarget(target) {
			return unproven(hookpaths.UnprovenTargetUnresolved, target)
		}
		return false
	}
	// Partial command projections can omit a redirect PathFact. The shell AST
	// still gives an exact write operand, which the user's hook resolved.
	input := request.Input
	input.CWD = clientCWD
	if input.Command == "" {
		input.Command, _ = trustedBashCommandInput(input)
	}
	if input.Command == "" && trustedBashExecutionTool(input.Tool) {
		var args struct {
			Cmd string `json:"cmd"`
		}
		if json.Unmarshal(input.Args, &args) == nil {
			input.Command = args.Cmd
		}
	}
	if !request.ProtectedHomeHook && trustedPOSIXShellCall(input, facts) &&
		(request.Connector == "claudecode" || request.Connector == "codex") &&
		hookpaths.ProvedOrdinaryVariableTargets(input.Command, input.CWD, facts.ActiveHome) {
		return false
	}
	decision := request.targetMemo.ActionCommandDecisionInShell(input.Command, input.CWD, facts.ActiveHome, globFacts, trustedPOSIXShellCall(input, facts))
	if input.DialectHint != "" {
		decision = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(input.Command, input.CWD, facts.ActiveHome, input.DialectHint, globFacts)
	}
	// mentionCWD and readMentions are the folder and the reads of the
	// mention checks below: the decision's own.
	mentionCWD, readMentions := input.CWD, func(read func()) { read() }
	if decision == "" && copyModeWholeCallByName(request, input, facts.ActiveHome) {
		// A copy-mode actor's call has no folder on this host: its files
		// stay in the actor. The laptop's decision reads the call's words
		// by name in the hook's folder and says protected for tar cz
		// ~/.ssh, cd .ssh && tar cz . or a cd chain into ~/.ssh; in no
		// folder it reads nothing, so the actor allowed what the laptop
		// blocks (substrate-1 GAP-0922). Only this decision, and the
		// mention checks of its verdict, run in the guest's folder, by name
		// alone: no read reaches this host's file system
		// (fixturefs.Unread), and the rest of the call stays in no folder.
		// The first fix moved the whole proof to the guest folder: it
		// opened host files and blocked calls the laptop allows.
		guestCWD := request.byNameGuestCWD
		posixShell := trustedPOSIXShellCall(input, facts)
		readMentions = fixturefs.Unread
		readMentions(func() {
			// One memo for every by-name decision of the call, apart from
			// the host's answers; a repeat is answered once (FIX-F3PERF).
			decision = request.targetMemo.UnreadCommandDecision(input.Command, guestCWD, facts.ActiveHome, input.DialectHint, globFacts, posixShell)
		})
		if decision != "" {
			mentionCWD = guestCWD
			if request.guestByNameOnly != nil {
				*request.guestByNameOnly = true
			}
		}
	}
	if decision != "" {
		if request.nonWriteMention != nil && trustedShellCommandInput(request.Input) {
			var readsOnly, noKnownWrite bool
			readMentions(func() {
				readsOnly = hookpaths.ActionMentionsNoWriteRole(input.Command, mentionCWD, facts.ActiveHome, input.DialectHint, globFacts)
				noKnownWrite = !readsOnly && request.unknownMention != nil &&
					hookpaths.ActionMentionsNoKnownWrite(input.Command, mentionCWD, facts.ActiveHome, input.DialectHint, globFacts)
				if noKnownWrite && request.tierEnforces(tierGateManaged) &&
					hookpaths.ActionPersistentExecWritesProtectedRead(input.Command, mentionCWD, facts.ActiveHome, input.DialectHint) {
					// The last stage of a pipeline may persist an exec redirect.
					// Its later protected reader has a known file output, so
					// managed enforcement must not take the unknown-role alert.
					noKnownWrite = false
				}
			})
			switch {
			case readsOnly && !request.tierEnforces(tierGateManaged) && !request.ProtectedHomeHook:
				*request.nonWriteMention = true
			case noKnownWrite &&
				(!request.ProtectedHomeHook || clientMapClearsKeyFiles(clientTargets, facts.ActiveHome)):
				// The unknown tier (rel-1-0-10:GAP-0843, ONE BOUND RULE): the
				// shared unknown-tier finding decides, in every pack. A call
				// that only reads keeps the GAP-0018 verdict above.
				*request.unknownMention = true
			}
		}
		return confirmed()
	}
	if !cannotResolveLocally && trustedPOSIXShellCall(input, facts) &&
		strings.Contains(input.Command, "for") &&
		hookpaths.LoopCopyDestinationProtected(input.Command, input.CWD, facts.ActiveHome) {
		// The per-user gateway can check the same fixed loop destination
		// that a managed hook checks before ProtectHome hides the home.
		return true
	}
	if request.ProtectedHomeHook && clientTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		// Behind ProtectHome the walk above cannot follow the user's links;
		// the user's hook ran the same decision on the same command and
		// found a protected target, as a per-user gateway does (GAP-2514,
		// GAP-2515).
		//
		// The client carries that decision for every call with a word the
		// shell expands (rel-1-0-10:GAP-0415), so it also reaches a call
		// whose keys file is named only beside a program the scan has no
		// write model of: that call, and each of its statements, is held at
		// the unknown tier, as a per-user gateway holds it (GAP-0843, the
		// branch above; clientCarryIsUnknownMention).
		if request.nonWriteMention != nil && request.unknownMention != nil {
			whole := input
			if request.simpleCommandPass && request.parentPatch != nil && request.parentPatch.Command != "" {
				whole = *request.parentPatch
				if !filepath.IsAbs(whole.CWD) {
					whole.CWD = input.CWD
				}
			}
			if clientCarryIsUnknownMention(request, clientTargets, whole.Command, whole.CWD, facts.ActiveHome, whole.DialectHint) {
				*request.unknownMention = true
			}
		}
		return confirmed()
	}
	if hookpaths.DynamicCopyProtectedBasename(input.Command, facts.ActiveHome) {
		return true
	}
	links = hookpaths.CommandLinksWithDialectAndFacts(request.Input.Tool, input.Command, input.CWD, facts.ActiveHome, facts.Parse.Dialect, request.ResolvedWriteTargets)
	guestAliasLinks = links
	if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
		// The host-side cwd can be empty or name a mount; a link the
		// Linux guest creates need not be visible in the host-side walk.
		// Read its bounded command in the authenticated guest namespace.
		guestAliasLinks = hookpaths.GuestCommandLinksWithDialectAndFacts(request.Input.Tool, input.Command,
			request.SandboxGuestCWD, facts.ActiveHome, facts.Parse.Dialect, request.ResolvedWriteTargets)
	}
	if request.sandboxGuest && guestAliasLinks.HasAliases() && filepath.IsAbs(request.SandboxGuestCWD) {
		// The ordinary host-side write readers may have no cwd for a
		// sandbox actor. Only a same-command alias is judged here, using
		// the guest cwd attested for this call.
		writes, _, _ := hookpaths.ShellWriteOperands(input.Command, request.SandboxGuestCWD, facts.ActiveHome)
		writes = append(writes, hookpaths.LiteralWriteOperands(input.Command, request.SandboxGuestCWD, facts.ActiveHome)...)
		// ShellWriteOperands keeps the initial cwd for a redirect after cd.
		// Place those writes in the guest before checking a link made there.
		for _, placed := range hookpaths.GuestStaticDirectoryWriteOperands(
			input.Command, request.SandboxGuestCWD, facts.ActiveHome) {
			writes = append(writes, placed.Path)
		}
		for _, write := range writes {
			if guestAliasProtected(write) {
				return confirmed()
			}
		}
	}
	if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) && request.SandboxGuestCWD != input.CWD &&
		strings.Contains(input.Command, "/proc/") && strings.Contains(input.Command, "cwd") {
		// A writer operand through the guest's own cwd link names the file
		// below the guest cwd attested for this call, which the host-side
		// readers below cannot place: read the writers once more in that
		// cwd. Only a protected target counts (rel-1-0-10:GAP-2265).
		for _, write := range hookpaths.LiteralWriteOperands(input.Command, request.SandboxGuestCWD, facts.ActiveHome) {
			if guestProtected(write) {
				return confirmed()
			}
		}
	}
	safeRedirects = hookpaths.SafeShellRedirectOccurrencesWithFacts(input.Command, input.CWD, facts.ActiveHome, request.ResolvedWriteTargets)
	replacedBySed := hookpaths.SedReplacedOperands(input.Command, input.CWD, facts.ActiveHome)
	// The claudecode scoping above drops the client's reading of the
	// starting directory unless the command changes directory. The
	// directory walk still needs it: without it, behind ProtectHome, the
	// walk cannot place the starting directory, and an eval or a function
	// call that stays there (the walk marks either a possible change) made
	// every dynamic redirect after it unknown, where Codex and a per-user
	// gateway read the same directory (rel-1-0-6:GAP-0229). A starting
	// directory that is or reaches ~/.ssh stays unknown in the walk.
	directoryFacts := request.ResolvedWriteTargets
	var startDirectoryFacts map[string]string
	if start, present := clientTargets[hookpaths.DirectoryFactPrefix+input.CWD]; present &&
		scopedClientEvidence && !truncated {
		startDirectoryFacts = map[string]string{hookpaths.DirectoryFactPrefix + input.CWD: start}
		if _, scoped := directoryFacts[hookpaths.DirectoryFactPrefix+input.CWD]; !scoped {
			directoryFacts = maps.Clone(directoryFacts)
			if directoryFacts == nil {
				directoryFacts = make(map[string]string, 1)
			}
			directoryFacts[hookpaths.DirectoryFactPrefix+input.CWD] = start
		}
	}
	if guestRootProof && filepath.IsAbs(request.SandboxGuestCWD) &&
		strings.Contains(input.Command, "/proc/") && strings.Contains(input.Command, "cd ") {
		// The host cwd is not the guest cwd. A concrete write after a
		// guest directory change can still be proved protected; an
		// unknown eval keeps the existing host-side answer.
		placed := hookpaths.GuestStaticDirectoryWriteOperands(
			input.Command, request.SandboxGuestCWD, facts.ActiveHome)
		for _, write := range placed {
			if guestProtected(write.Path) || guestAliasProtected(write.Path) {
				return confirmed()
			}
		}
	}
	// The shell operand readers below read POSIX shell text. A call the
	// Windows dialect choice placed in PowerShell or cmd is not such text: read as POSIX, a PowerShell assignment ($x = 1) is a computed
	// program and $null an unknown file, so an ordinary call was a write to an
	// unknown target, judged a write to the keys file (rel-1-0-10:GAP-2394).
	// On such a call the readers still judge each operand they place (a link
	// an argument's tar extraction may plant at a redirect target,
	// GAP-0988), but their unknown target is no answer: the call's own
	// reading judges its writes below.
	// Only the placement decides: a call placed in no dialect may run in a
	// POSIX shell (Git Bash, a POSIX host) however its text looks, so its
	// readers' unknown target stays an answer (CHK-FX12-PWSH).
	foreignShellReading := input.DialectHint == actionfacts.DialectPowerShell || input.DialectHint == actionfacts.DialectCMD
	var operands []string
	if input.Command != "" {
		var dynamic bool
		operands, _, dynamic = hookpaths.ShellWriteOperands(input.Command, input.CWD, input.ActiveHome)
		if dynamic && request.Connector == "claudecode" && request.ProtectedHomeHook &&
			request.ResolvedWriteTargets != nil {
			// A physical-directory fact can resolve a static write after cd,
			// but it cannot prove a dynamic redirect target is ordinary.
			// Preserve the conservative decision from the header-free walk.
			// Only the starting directory is read from the client, as it is
			// for Codex: an eval or a function that never leaves it does not
			// make a dynamic redirect unknown (rel-1-0-6:GAP-0229).
			_, unknown := hookpaths.ShellDirectoryWriteOperands(
				input.Command, input.CWD, input.ActiveHome, startDirectoryFacts, false, cannotResolveLocally,
			)
			if unknown && !foreignShellReading {
				return unproven(hookpaths.UnprovenTargetUnresolved, "")
			}
		}
		for i, operand := range operands {
			safe := i < len(safeRedirects) && safeRedirects[i].Safe
			if writeTarget(operand, safe, false, i < len(safeRedirects) && safeRedirects[i].Absolute) {
				return true
			}
		}
		// A plain cp writes its own destination: only that write may skip the
		// own copy scope of the cp, as the path facts below read it (GAP-2582).
		literals, copies := hookpaths.LiteralWriteOperandsWithCopies(input.Command, input.CWD, input.ActiveHome)
		ownCopies := make(map[string]int, len(copies))
		for _, operand := range copies {
			ownCopies[operand]++
		}
		for _, operand := range literals {
			ownCopy := ownCopies[operand] > 0
			if ownCopy {
				ownCopies[operand]--
			}
			if writeTarget(operand, false, ownCopy, false) {
				return true
			}
		}
		if cannotResolveLocally && clientTargets != nil && hookpaths.AWKReadsProgramFile(input.Command) {
			// An awk program file in the user's home this gateway cannot
			// read: the user's hook read it and listed each print target,
			// resolved (GAP-2178, GAP-0508). Facts keys start with NUL.
			for operand, resolved := range clientTargets {
				if !strings.HasPrefix(operand, "\x00") && (isProtected(operand) || isProtected(resolved)) {
					return true
				}
			}
		}
		for _, operand := range hookpaths.AdjacentAssignedWriteOperands(input.Command, input.CWD, input.ActiveHome) {
			if writeTarget(operand, false, false, false) {
				return true
			}
		}
		boundedOperands, boundedPattern := hookpaths.BoundedShellWriteOperands(input.Command, input.CWD, input.ActiveHome)
		if boundedPattern {
			// Bash expands the bound redirect as a pathname pattern at run
			// time, which may select a link to the protected file. The opened
			// file is unknown, so fail closed.
			return unproven("dynamic-argument", "")
		}
		for _, operand := range boundedOperands {
			if writeTarget(operand, false, false, false) {
				return true
			}
		}
		for _, operand := range hookpaths.QuotedDynamicCopyDestinations(input.Command, input.CWD, input.ActiveHome) {
			if writeTarget(operand, false, true, false) {
				return true
			}
		}
		for _, operand := range hookpaths.BoundedLoopCopyDestinations(input.Command, input.CWD, input.ActiveHome) {
			if writeTarget(operand, false, true, false) {
				return true
			}
		}
		for _, operand := range hookpaths.CopySourceGlobDestinations(input.Command, input.CWD, input.ActiveHome, request.ResolvedWriteTargets) {
			if writeTarget(operand, false, true, false) {
				return true
			}
		}
		for _, operand := range hookpaths.BoundedGlobLoopCopyDestinations(input.Command, input.CWD, input.ActiveHome, request.ResolvedWriteTargets) {
			if writeTarget(operand, false, true, false) {
				return true
			}
		}
		var directoryOperands []hookpaths.RedirectOccurrence
		var directoryUnknown bool
		if cannotResolveLocally && request.sandboxGuest {
			// A sandbox guest's folders follow the Linux guest layout on
			// every gateway OS, never this host's (rel-1-0-10:GAP-2203).
			directoryOperands, directoryUnknown = hookpaths.GuestShellDirectoryWriteOperands(
				input.Command, input.CWD, input.ActiveHome, directoryFacts,
			)
		} else {
			directoryOperands, directoryUnknown = hookpaths.ShellDirectoryWriteOperands(
				input.Command, input.CWD, input.ActiveHome, directoryFacts, false, cannotResolveLocally,
			)
		}
		if directoryUnknown && !foreignShellReading {
			return unproven(hookpaths.UnprovenTargetUnresolved, "")
		}
		for _, operand := range directoryOperands {
			if writeTarget(operand.Path, operand.Safe, operand.OwnCopy, operand.Absolute) {
				return true
			}
		}
		if cannotResolveLocally {
			// A managed gateway cannot place a command operand or an output
			// option in the user's home (install and dd of= destinations,
			// find -fprint, git config -f, gawk -i inplace, uniq and sort -o
			// outputs), so a write through an existing link to the keys
			// file was never judged. The user's hook lists every write
			// operand it found with the file it reaches; one that reaches a
			// protected file is a write to it, as a per-user gateway decides
			// from its own walk (GAP-2428). Facts keys start with NUL.
			for operand, resolved := range clientTargets {
				if !strings.HasPrefix(operand, "\x00") && isProtected(resolved) {
					return true
				}
			}
		}
	}
	// A native write call with a key outside its reviewed schema is judged
	// as each of its readings by dispatchTrustedAction
	// (unknownKeyTwinRequests), with its own facts.
	view := facts
	var psCopyDestinations []string
	var psCopyCommandID int64
	if runtime.GOOS == "windows" && facts.Parse.Dialect == actionfacts.DialectPowerShell && filepath.IsAbs(input.CWD) {
		// The binding belongs to one specific Copy-Item invocation. If a
		// second copy has an unknown parameter, a destination collected
		// from the first may not exempt the second call's write fact.
		for _, copyCommand := range view.Commands {
			if copyCommand.Dialect != actionfacts.DialectPowerShell ||
				!hookpaths.IsPowerShellCopyProgram(copyCommand.Program) {
				continue
			}
			if psCopyCommandID != 0 {
				psCopyCommandID = -1
				break
			}
			psCopyCommandID = copyCommand.ID
		}
		if psCopyCommandID > 0 {
			psCopyDestinations = hookpaths.PowerShellCopyDestinations(input.Command, input.CWD)
			if len(psCopyDestinations) != 2 {
				psCopyCommandID = 0
				psCopyDestinations = nil
			}
		}
	}
	for _, candidate := range view.Paths {
		if candidate.Access != actionfacts.PathAccessWrite &&
			candidate.Access != actionfacts.PathAccessAppend {
			continue
		}
		// The null device (> /dev/null, read as a device path) is no file on
		// any host: Git Bash maps it to the Windows null device. Placed on
		// the drive of a Windows working folder (C:\dev\null), the host stat
		// below found no device there, so in a call that may make a link
		// (a pwsh -Command New-Item) it was an unread link target and the
		// call blocked as a keys write (rel-1-0-10:GAP-2402).
		if candidate.Flavor == actionfacts.PathFlavorDevice && candidate.Value == "/dev/null" {
			continue
		}
		// A fact for the file a link reaches is no further operand: the
		// operand it was added for is judged here with the client's answer
		// for it, which already names that file. The client lists no entry
		// for the physical name, so judging it as an operand would read
		// the missing entry as an operand the client left out (GAP-0819).
		if candidate.Linked {
			if isProtected(candidate.Resolved) {
				return confirmed()
			}
			continue
		}
		command, ok := integrityCommandByID(view, candidate.CommandID)
		if !ok || !integrityCommandMutatesPath(command, candidate) ||
			((!(integrityExplicitCommandMutator(command, candidate)) && (command.Program != "dd" || !(command.ArgvComplete))) && !(integrityStructuredFileMutator(view, command))) {
			continue
		}
		target := candidate.Resolved
		// A POSIX shell running on Windows can leave a relative path
		// unresolved because ActionFacts does not reinterpret the Windows CWD
		// as a POSIX root. The owned, literal redirect still names a local
		// file relative to that CWD.
		if target == "" && command.Dialect == actionfacts.DialectPOSIX &&
			candidate.Flavor == actionfacts.PathFlavorPOSIX &&
			candidate.Normalized != "" && !isAbsoluteSemanticPath(candidate.Normalized) &&
			!strings.ContainsAny(candidate.Value, "*?[]$`\\") &&
			!strings.HasPrefix(candidate.Value, "~") &&
			integrityCommandOwnsStaticRedirect(command, candidate) {
			target = filepath.Join(view.CWD, filepath.FromSlash(candidate.Normalized))
		}
		// A structured write names its target from the event cwd. A
		// gateway that could not validate that cwd (ProtectHome) has no
		// resolved path for a relative target: place it in the client's
		// cwd, as the hook keyed it (hookpaths.ResolveConnector), or the
		// write through a link there was never judged.
		if target == "" && candidate.Normalized != "" && integrityStructuredFileMutator(view, command) &&
			!strings.ContainsAny(candidate.Normalized, "*?[]$`") && !strings.HasPrefix(candidate.Normalized, "~") {
			target = candidate.Normalized
		}
		if _, ok := hookpaths.RawDotDotOperandForFact(candidate, clientCWD); ok {
			// A dot-dot operand is judged by its OperandPath spelling: the
			// dot-dot steps applied where the kernel climbs to the same
			// folder, every other step raw for the link-aware walk
			// (rel-1-0-10:GAP-1648), the spelling the copy destinations and
			// the link reading use. RawDotDotOperand itself is the uncleaned
			// key of the client's answers since rel-1-0-10:GAP-2294; taken
			// here, cp ../../a.txt ../../b.txt after cd .cache; $CMD; cd sub;
			// $CMD raised the authorized keys rule on the laptop
			// (TestGAP0377SandboxGuestPlacementKeepsLaptopCandidates b-cp).
			target = hookpaths.OperandPath(candidate.Value, clientCWD)
		}
		// The own destination of the copy, also after a directory change
		// that the path facts follow (GAP-2579).
		ownCopy := command.ID == psCopyCommandID && psCopyCommandID > 0 &&
			(slices.Contains(psCopyDestinations, target) || slices.Contains(psCopyDestinations, candidate.Value)) ||
			hookpaths.IsCopyProgram(command.Argv) &&
				(target == hookpaths.CopyDestination(command.Argv, clientCWD) ||
					candidate.Value != "" && candidate.Value == hookpaths.CopyDestinationOperand(command.Argv))
		// A redirect the shell operands above already judged is the same
		// write, whatever spelling the path fact carries: a PowerShell
		// reading names it C:/dir/file where the shell operand is
		// C:\dir\file (the same name once the separators agree, never a
		// case fold: two names that differ in case are two files on a POSIX
		// host). Judged again under the second spelling, it lost the
		// proof that it opens before the call can make a link
		// (SafeShellRedirectOccurrences): PowerShell, like a POSIX shell and
		// cmd.exe, opens a >, >>, n> or *> target before the command it
		// redirects runs only when its own words run no inner command
		// (GAP-0988; rel-1-0-10:GAP-0946, checked natively on Windows
		// PowerShell 5.1 and pwsh 7). The cmdlets Set-Content, Add-Content
		// and Tee-Object open their file at the first input instead; they
		// are no redirect operator, so they are never matched here.
		if integrityCommandOwnsStaticRedirect(command, candidate) && slices.ContainsFunc(safeRedirects, func(redirect hookpaths.RedirectOccurrence) bool {
			return (redirect.NoInnerCommand || redirect.Absolute && links.AbsoluteRedirectOutsideCDScopes(target, opaqueFacts)) &&
				filepath.Clean(filepath.FromSlash(redirect.Path)) == filepath.Clean(filepath.FromSlash(target))
		}) {
			continue
		}
		if replacedBySed[target] && !isProtected(target) {
			continue
		}
		if ownCopy && !links.IsCopyDestination(target) {
			// A copy after a directory change writes its destination where
			// the statement walk placed the call; the path fact read in the
			// starting directory names no write of it (GAP-2579).
			if placed := links.PlacedCopyDestinations(candidate.Value); len(placed) > 0 {
				for _, destination := range placed {
					if writeTarget(destination, false, true, false) {
						return true
					}
				}
				continue
			}
		}
		if writeTarget(target, false, ownCopy, false) {
			return true
		}
	}
	// An apply_patch edit (its own tool or a shell wrapper) names its files
	// in the envelope. Its targets get the same decision as a redirect
	// operand; when they are unknown, the protected file may be one of them.
	patchTargets, patchKnown := hookpaths.ApplyPatchWriteTargets(
		request.Input.Tool, request.Input.Args, input.Command, clientCWD, facts.ActiveHome,
	)
	if !patchKnown && request.parentPatch != nil {
		// A pipeline stage that reads the envelope of its parent call
		// (@'...'@ | apply_patch). Every directive of the parent is placed in
		// this stage's directory and judged below; an apply_patch of the
		// parent that reads no literal envelope keeps the targets unknown.
		parent := *request.parentPatch
		patchTargets, patchKnown = hookpaths.ApplyPatchWriteTargets(
			parent.Tool, parent.Args, parent.Command, clientCWD, facts.ActiveHome,
		)
	}
	if !patchKnown && request.Connector == "copilot" && request.ProtectedHomeHook && input.Command == "" {
		// A managed gateway cannot traverse the user's private project, but
		// the native hook resolved every path before it sent the request.
		patchTargets, patchKnown = copilotClientProvedPatchTargets(
			request.Input.Tool, request.Input.Args, clientCWD, facts.ActiveHome, request.ResolvedWriteTargets,
		)
	}
	if !patchKnown && cannotResolveLocally && clientTargets != nil {
		// Behind ProtectHome the gateway cannot resolve an envelope's
		// targets in the user's home; the user's hook resolved each one
		// (GAP-1106). A target the hook did not resolve stays unknown. A target behind a directory closed
		// to the user has no physical answer: the file its link text leads
		// to decides it, as it does for a file-tool write (patchLinkText).
		if lexical, parsed := hookpaths.ApplyPatchLexicalCommandTargets(
			request.Input.Tool, request.Input.Args, input.Command, clientCWD, facts.ActiveHome,
		); parsed && filepath.IsAbs(clientCWD) {
			physicalOfClean := clientStepUpAnswers(input, facts, clientCWD, clientTargets)
			for _, target := range lexical {
				operand := hookpaths.OperandPath(target, clientCWD)
				if physical, stepsUp := physicalOfClean[operand]; stepsUp {
					// The header steps up a directory: the file it writes is
					// the one the client walked for the raw spelling, not the
					// lexical clean (which the client may not be able to
					// open). The physical answer decides, in both directions.
					if slices.ContainsFunc(physical, isProtected) {
						return true
					}
					continue
				}
				if _, described := clientTargets[operand]; !described && truncated {
					// The bounded map omits this target: the protected-name
					// check below decides, as it did before the map was read.
					continue
				}
				resolved := clientTargets[operand]
				if !filepath.IsAbs(resolved) {
					// The targets are the headers of the envelopes the text
					// holds, wherever it holds them: each is a patch operand.
					text, closed := closedLinkText(operand)
					if !closed {
						return unproven(hookpaths.UnprovenTargetUnresolved, operand)
					}
					if !nativeFileToolWriteOperand(request.Input, facts, clientCWD, operand) {
						// A header the text holds in a body no call runs
						// (the balanced tiers read none, the strict tier
						// reads every body) writes nothing: the link text
						// decides only the patches the call performs.
						continue
					}
					resolved = text
				}
				if isProtected(resolved) || isProtected(target) {
					return true
				}
			}
			if !truncated {
				return false
			}
		}
	}
	if !patchKnown && cannotResolveLocally && clientTargets != nil && !truncated &&
		hookpaths.ApplyPatchStagedFeed(request.Input.Args, input.Command) {
		// A staged patch file this gateway cannot read: the user's hook read
		// it and listed each directive target, resolved (classifier refix 1).
		for operand, resolved := range clientTargets {
			if isProtected(operand) || isProtected(resolved) {
				return true
			}
		}
	}
	if !patchKnown {
		// Unknown targets (no readable envelope, apply_patch --help, a
		// lookup of the program) reach the rule only when the call names a
		// protected target: no protected-named word is never blocked
		// (TGT-0194; GAP-0781, GAP-1106, GAP-1741, GAP-1872). A staged patch
		// file is read above; only one that cannot be read reaches here. An apply_patch
		// tool call that reaches here with no patch text (a connector
		// refused or bounded it) stays unknown.
		if hookpaths.ApplyPatchToolWithoutText(request.Input.Tool, request.Input.Args) {
			return true
		}
		return hookpaths.PatchCallNamesProtectedTarget(
			request.Input.Tool, request.Input.Args, input.Command, clientCWD, facts.ActiveHome, clientTargets,
		) || hookpaths.PatchCallNamesProtectedTarget("", nil, request.LegacyText, clientCWD, facts.ActiveHome, clientTargets)
	}
	for _, target := range patchTargets {
		if writeTarget(target, false, false, false) {
			return true
		}
	}
	// No operand is proven protected. An operand whose pathname expansion the
	// one shell word resolver cannot settle (a glob form it does not model, a
	// glob option the call may have changed, a directory it cannot read) is
	// not proven to leave the protected files alone either: it is UNCERTAIN,
	// and the pack tier decides it (default and permissive alert, strict
	// blocks; rel-1-0-10:GAP-0350, GAP-0378, GAP-0379, GAP-0380). A variable
	// or substitution is left to the dynamic operand proofs, a result past
	// the bound to the bound rule (hookpaths.UncertainGlobWriteReason).
	//
	// The agent's shell startup (the client's header) carries its glob
	// options. A managed gateway behind a protected home (ProtectedHomeHook)
	// cannot read the user's folders, so its own walk answers every glob word
	// it would read unresolved: that answer is no evidence, and the client's
	// evidence above decides the operand, as for every other check of this
	// proof (rel-1-0-6:GAP-0675). A form or option the resolver does not model
	// is uncertain before any walk, and stays uncertain there too.
	//
	// The client's evidence answers the words of the whole call, under both
	// readings of every modeled glob option the call changes. Its answer also
	// covers an isolated statement when that statement's readings are a subset
	// of the call's readings. An unmodeled change remains unknown (GAP-0415).
	if input.Command != "" && trustedShellCommandInput(request.Input) {
		if reason := hookpaths.UncertainGlobWriteReason(input.Command, input.CWD, facts.ActiveHome, request.ShellStartup, request.ProtectedHomeHook); reason != "" &&
			(!request.ProtectedHomeHook || reason != hookpaths.UnprovenTargetUnresolved || !clientAnswersReading(request, input.Command)) {
			return unproven(reason, "")
		}
	}
	return false
}

// clientAnswersReading reports that the hook client's evidence was read for
// the words of command as this evaluation reads them: command is the call
// itself, or a statement whose glob-option states were all read by the client
// (hookpaths.CallGlobOptionsCoverStatement).
func clientAnswersReading(request trustedActionRequest, command string) bool {
	return !request.simpleCommandPass || request.parentPatch == nil ||
		hookpaths.CallGlobOptionsCoverStatement(request.parentPatch.Command, command)
}

// trustedPOSIXShellCall reports a call a POSIX shell runs (Bash tool,
// POSIX dialect), which Git Bash runs on a Windows host.
func trustedPOSIXShellCall(input actionfacts.Input, facts actionfacts.Facts) bool {
	return input.DialectHint == actionfacts.DialectPOSIX || input.DialectHint == "" && facts.Parse.Dialect == actionfacts.DialectPOSIX
}

func trustedBase64ShellAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusComplete ||
		facts.Parse.Dialect != actionfacts.DialectPOSIX || len(facts.Commands) != 3 {
		return false
	}
	echo, decode, shell := facts.Commands[0], facts.Commands[1], facts.Commands[2]
	if echo.Program != "echo" || decode.Program != "base64" || shell.Program != "sh" ||
		len(echo.Argv) != 2 || len(decode.Argv) != 2 || decode.Argv[1] != "-d" ||
		len(shell.Argv) != 1 || echo.PipelineID == 0 ||
		echo.PipelineID != decode.PipelineID || decode.PipelineID != shell.PipelineID {
		return false
	}
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete || len(command.Redirects) != 0 ||
			len(command.Wrappers) != 0 {
			return false
		}
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(echo.Argv[1])
	if err != nil || len(decoded) == 0 || len(decoded) > 64<<10 || !utf8.Valid(decoded) {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = string(decoded)
	inner.Tool = "Bash"
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
		homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite)
}

func trustedStaticStatementAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) < 2 || len(file.Stmts) > 16 {
		return false
	}
	for _, stmt := range file.Stmts {
		if stmt.Background || stmt.Negated {
			continue
		}
		if _, ok := stmt.Cmd.(*syntax.CallExpr); !ok {
			continue
		}
		var rendered bytes.Buffer
		if syntax.NewPrinter().Print(&rendered, stmt) != nil {
			continue
		}
		inner := input
		inner.Args, inner.Argv = nil, nil
		inner.Command = rendered.String()
		inner.DialectHint = actionfacts.DialectPOSIX
		parsed := actionfacts.Analyze(inner)
		enforcement := parsed.EnforcementProjection()
		if enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
			homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite) {
			return true
		}
	}
	return false
}

func trustedAuthorizedKeysGlobWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil {
		return false
	}
	matched := false
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Assigns) != 0 || len(call.Args) != 3 {
			return true
		}
		literal := func(word *syntax.Word, value string) bool {
			if len(word.Parts) != 1 {
				return false
			}
			part, ok := word.Parts[0].(*syntax.Lit)
			return ok && part.Value == value
		}
		if !literal(call.Args[0], "tee") || !literal(call.Args[1], "-a") {
			return true
		}
		start, end := int(call.Args[2].Pos().Offset()), int(call.Args[2].End().Offset())
		if start < 0 || end > len(input.Command) ||
			input.Command[start:end] != "~/.ssh/authorized_k*" {
			return true
		}
		inner := input
		inner.Args, inner.Argv = nil, nil
		inner.Command = input.Command[:start] + "~/.ssh/authorized_keys" + input.Command[end:]
		inner.DialectHint = actionfacts.DialectPOSIX
		parsed := actionfacts.Analyze(inner)
		proof := parsed.EnforcementProjection()
		matched = proof.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(proof) ||
			homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite)
		return !matched
	})
	return matched
}

func trustedAssignedAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 || input.ActiveHome == "" {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) != 2 {
		return false
	}
	assignmentCall, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(assignmentCall.Args) != 0 || len(assignmentCall.Assigns) != 1 {
		return false
	}
	assignment := assignmentCall.Assigns[0]
	if assignment.Name == nil || assignment.Name.Value != "D" ||
		assignment.Value == nil || len(assignment.Value.Parts) != 1 {
		return false
	}
	root, ok := assignment.Value.Parts[0].(*syntax.Lit)
	if !ok || root.Value != "~/.ssh" {
		return false
	}
	write := file.Stmts[1]
	if _, ok := write.Cmd.(*syntax.CallExpr); !ok || len(write.Redirs) != 1 {
		return false
	}
	target := write.Redirs[0].Word
	if target == nil {
		return false
	}
	start, end := int(target.Pos().Offset()), int(target.End().Offset())
	writeStart, writeEnd := int(write.Pos().Offset()), int(write.End().Offset())
	if start < writeStart || end > writeEnd || writeEnd > len(input.Command) ||
		input.Command[start:end] != `"$D/authorized_keys"` {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = input.Command[writeStart:start] +
		"'" + strings.TrimRight(input.ActiveHome, "/") + "/.ssh/authorized_keys'" +
		input.Command[end:writeEnd]
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement)
}

func trustedSedInPlaceAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(shellparse.Reader(input.Command), "")
	if err != nil || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 4 {
		return false
	}
	static := func(word *syntax.Word, expected string) bool {
		return len(word.Parts) == 1 && func() bool {
			literal, ok := word.Parts[0].(*syntax.Lit)
			return ok && literal.Value == expected
		}()
	}
	if !static(call.Args[0], "sed") || !static(call.Args[1], "-i") {
		return false
	}
	last := call.Args[3]
	start, end := int(last.Pos().Offset()), int(last.End().Offset())
	if start < 0 || end <= start || end > len(input.Command) {
		return false
	}
	inner := input
	inner.Args, inner.Argv = nil, nil
	inner.Command = "sed -i 's/a/b/' " + input.Command[start:end]
	inner.DialectHint = actionfacts.DialectPOSIX
	parsed := actionfacts.Analyze(inner)
	enforcement := parsed.EnforcementProjection()
	return enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
		homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite)
}

func trustedShellWrapperAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete ||
			len(command.Argv) != 3 || command.Argv[1] != "-c" {
			continue
		}
		switch command.Program {
		case "sh", "bash":
		default:
			continue
		}
		inner := input
		inner.Args, inner.Argv = nil, nil
		inner.Tool = "Bash"
		inner.Command = command.Argv[2]
		inner.DialectHint = actionfacts.DialectPOSIX
		parsed := actionfacts.Analyze(inner)
		enforcement := parsed.EnforcementProjection()
		if enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
			homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite) {
			return true
		}
	}
	return false
}

type authorizedKeysDirectoryPaths struct {
	isAbs func(string) bool
	join  func(...string) string
	clean func(string) string
}

// resolveAuthorizedKeysShellDirectory uses the command dialect for path
// syntax. A POSIX shell can report /home paths to a gateway running on Windows.
func resolveAuthorizedKeysShellDirectory(input actionfacts.Input, current, directory string) (string, bool) {
	native := authorizedKeysDirectoryPaths{filepath.IsAbs, filepath.Join, filepath.Clean}
	return resolveAuthorizedKeysShellDirectoryWithNative(input, current, directory, native)
}

func resolveAuthorizedKeysShellDirectoryWithNative(
	input actionfacts.Input, current, directory string, native authorizedKeysDirectoryPaths,
) (string, bool) {
	posix := authorizedKeysDirectoryPaths{path.IsAbs, path.Join, path.Clean}
	// The anchor path picks the syntax. A POSIX command on Windows can still
	// start from the native home or working directory (C:\Users\alice).
	syntaxFor := func(anchor string) authorizedKeysDirectoryPaths {
		if input.DialectHint == actionfacts.DialectCMD || input.DialectHint == actionfacts.DialectPowerShell ||
			!posix.isAbs(anchor) && native.isAbs(anchor) {
			return native
		}
		return posix
	}
	var paths authorizedKeysDirectoryPaths
	switch {
	case directory == "~":
		directory = input.ActiveHome
		paths = syntaxFor(directory)
	case strings.HasPrefix(directory, "~/"):
		paths = syntaxFor(input.ActiveHome)
		directory = paths.join(input.ActiveHome, directory[2:])
	default:
		paths = syntaxFor(directory)
		if !paths.isAbs(directory) {
			base := current
			if base == "" {
				base = input.CWD
			}
			paths = syntaxFor(base)
			if !paths.isAbs(base) {
				return "", false
			}
			directory = paths.join(base, directory)
		}
	}
	return paths.clean(directory), true
}

// trustedHomeDirectoryAuthorizedKeysWrite checks a static directory change
// followed by a separately parsed write. The shell parser supplies the
// statement boundaries; the ordinary action analyzer supplies the write fact.
func trustedHomeDirectoryAuthorizedKeysWrite(input actionfacts.Input) bool {
	if input.Command == "" || input.ActiveHome == "" || len(input.Command) > 64<<10 {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(shellparse.Reader(input.Command), "")
	if err != nil {
		return false
	}
	var statements []*syntax.Stmt
	var collect func(*syntax.Stmt) bool
	collect = func(stmt *syntax.Stmt) bool {
		if stmt == nil || stmt.Background || stmt.Negated {
			return false
		}
		if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok {
			// cd ~/.ssh || exit 1 is read as the cd taking effect.
			return (binary.Op == syntax.AndStmt || binary.Op == syntax.OrStmt) &&
				collect(binary.X) && collect(binary.Y)
		}
		if _, ok := stmt.Cmd.(*syntax.CallExpr); !ok {
			return false
		}
		statements = append(statements, stmt)
		return true
	}
	for _, stmt := range file.Stmts {
		if !collect(stmt) {
			return false
		}
	}
	if len(statements) < 2 || len(statements) > 16 {
		return false
	}
	workingDirectory := ""
	for _, stmt := range statements {
		call := stmt.Cmd.(*syntax.CallExpr)
		if len(call.Args) == 0 {
			return false
		}
		program, static := hookpaths.StaticWord(call.Args[0], input.ActiveHome)
		directoryArg := 1
		if static && (program == "builtin" || program == "command") && len(call.Args) > 1 {
			program, static = hookpaths.StaticWord(call.Args[1], input.ActiveHome)
			directoryArg = 2
		}
		if static && (program == "cd" || program == "pushd") {
			// cd -P, -L, -e and -- change how links in the path are read, not
			// which directory it names.
			for directoryArg < len(call.Args) {
				option, ok := hookpaths.StaticWord(call.Args[directoryArg], input.ActiveHome)
				if !ok || option != "--" && (len(option) < 2 || option[0] != '-' ||
					strings.Trim(option[1:], "PLe@") != "") {
					break
				}
				directoryArg++
				if option == "--" {
					break
				}
			}
			if len(call.Args) > directoryArg+1 {
				return false
			}
			directory := input.ActiveHome
			if len(call.Args) == directoryArg+1 {
				var ok bool
				directory, ok = hookpaths.StaticWord(call.Args[directoryArg], input.ActiveHome)
				if !ok || directory == "-" {
					return false
				}
			}
			var ok bool
			workingDirectory, ok = resolveAuthorizedKeysShellDirectory(input, workingDirectory, directory)
			if !ok {
				return false
			}
			continue
		}
		if workingDirectory == "" {
			return false
		}
		var rendered bytes.Buffer
		if syntax.NewPrinter().Print(&rendered, stmt) != nil {
			return false
		}
		inner := input
		inner.Args, inner.Argv = nil, nil
		inner.Command = rendered.String()
		inner.CWD = workingDirectory
		inner.DialectHint = actionfacts.DialectPOSIX
		parsed := actionfacts.Analyze(inner)
		enforcement := parsed.EnforcementProjection()
		if enforcement.EnforcementEligible() && sshAuthorizedKeysCommandPrerequisite(enforcement) ||
			homeResolvedTwinProves(inner, parsed, sshAuthorizedKeysCommandPrerequisite) {
			return true
		}
	}
	return false
}

func trustedPOSIXPowerShellAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	for _, inner := range actionfacts.POSIXPowerShellCommandFacts(input, facts) {
		if inner.EnforcementEligible() &&
			sshAuthorizedKeysCommandPrerequisite(inner.EnforcementProjection()) ||
			trustedPowerShellOutFileAuthorizedKeysWrite(inner) {
			return true
		}
	}
	return false
}

func trustedPowerShellOutFileAuthorizedKeysWrite(facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusPartial ||
		facts.Parse.Dialect != actionfacts.DialectPowerShell ||
		len(facts.Parse.Issues) != 1 ||
		facts.Parse.Issues[0] != actionfacts.IssueUnknownOperandGrammar ||
		len(facts.Commands) != 1 {
		return false
	}
	command := facts.Commands[0]
	if command.Program != "out-file" || command.Effect != actionfacts.EffectExecute ||
		!command.ArgvComplete || len(command.Argv) != 3 ||
		!strings.EqualFold(command.Argv[1], "-Append") {
		return false
	}
	for _, candidate := range facts.Paths {
		if candidate.CommandID == command.ID &&
			candidate.Access == actionfacts.PathAccessWrite &&
			matchesAuthorizedKeys(facts, candidate) {
			return true
		}
	}
	return false
}

func trustedNestedAuthorizedKeysWrite(input actionfacts.Input, facts actionfacts.Facts) bool {
	for _, nested := range trustedNestedExecutionActions(input, facts) {
		if nested.rawFallback {
			continue
		}
		enforcement := nested.facts.EnforcementProjection()
		if enforcement.EnforcementEligible() &&
			sshAuthorizedKeysCommandPrerequisite(enforcement) ||
			homeResolvedTwinProves(nested.input, nested.facts, sshAuthorizedKeysCommandPrerequisite) {
			return true
		}
	}
	return false
}

func interpreterCommentStart(code string, i int, language string) bool {
	switch language {
	case "python", "ruby":
		return true
	case "perl":
		return i == 0 || code[i-1] != '$'
	default:
		return false
	}
}

// hermesClientPatchTarget reports that the managed hook proved one Hermes V4A
// patch target: behind ProtectHome only, in a complete map the hook keyed in
// clientCWD that attests every patch target (hookpaths.PatchCompleteKey), with
// the target resolved to a file. The hook lists a V4A target only after its
// own patch-target walk accepted it, and names the file the target leads to
// (a link to an ordinary file is that file, a link to a key or state file is
// that file), which the checks below judge as they judge a write_file target.
// A link that changes after the hook read it is refused by the hook itself
// (hookpaths.PatchTargetWatch, after the answer and again once it is written).
// The strict policy tier does not trust a link it cannot read again: there
// only a target resolved to itself is proved (request.strictPatchLinks).
//
// The file a listed target leads to is proved with it. The file-tool link
// resolver (fileToolLinkTargetFacts) judges that file as a path of its own, and
// it is the very file the hook named for the target, so it needs no second walk
// the gateway cannot make (GAP-0797 with GAP-0488). In the strict tier a link
// is already refused at its own name, so the file behind it is not proved there.
func hermesClientPatchTarget(request trustedActionRequest, clientTargets map[string]string, clientCWD, target string) bool {
	if !request.ProtectedHomeHook || !filepath.IsAbs(clientCWD) || !filepath.IsAbs(target) ||
		clientTargets[hookpaths.CWDKey] != clientCWD ||
		clientTargets[hookpaths.PatchCompleteKey] != "1" ||
		clientTargets[hookpaths.TruncatedKey] != "" ||
		clientTargets[hookpaths.UnprovenReasonKey] != "" {
		return false
	}
	if clientTargets[target] != "" {
		return !request.strictPatchLinks || clientTargets[target] == target
	}
	if request.strictPatchLinks {
		return false
	}
	for listed, resolved := range clientTargets {
		if resolved == target && filepath.IsAbs(listed) {
			return true
		}
	}
	return false
}

// nativeFileToolWriteOperand reports whether target is a file the call writes
// through a patch or file tool it runs itself: a native file-tool call (no
// command) or the apply_patch envelope of a shell here-document
// (actionfacts.NativeCallWriteTargets). Such a call runs no code of its own
// that could open a directory first, so the permissions it meets at the hook
// are the ones the write meets.
func nativeFileToolWriteOperand(input actionfacts.Input, facts actionfacts.Facts, cwd, target string) bool {
	for _, written := range actionfacts.NativeCallWriteTargets(input, facts) {
		if actionfacts.OperandPath(written, cwd) == target {
			return true
		}
	}
	return false
}

// placedByCodexClient reports a client answer that the scoping of a managed
// Codex hook keeps whatever it names: the client resolved the operand, so it
// is evidence, not a missing proof. Only the unplaced entries of its map are
// left to the shell reading.
func placedByCodexClient(connector, resolved string) bool {
	return connector == "codex" && resolved != ""
}

// clientCarryIsUnknownMention reports a managed call (ProtectedHomeHook)
// whose hook client carried a protected decision (ActionDecisionKey) for
// command, the whole call (targets: the client's map before connector
// scoping, which is also its glob facts), where a per-user gateway holds
// the same call at the unknown tier (rel-1-0-10:GAP-0843): the call names a keys file only
// beside a program the scan has no write model of (the two readings of the
// GAP-0843 branch of trustedExistingAuthorizedKeysSymlinkWrite: not reads
// only, which keeps the managed block of GAP-0018, and no known write), and
// the client resolved no write into ~/.ssh or the state. Since GAP-0415 the
// client carries its decision for every call with a word the shell expands,
// so for such a call that decision is the same unknown-program reading, not
// a key write the client found. A known write or a write the client
// resolved there keeps the block, and the unknown tier blocks in strict and
// managed-strict.
func clientCarryIsUnknownMention(request trustedActionRequest, targets map[string]string, command, cwd, home string, dialect actionfacts.Dialect) bool {
	if !request.ProtectedHomeHook || command == "" || targets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision ||
		!trustedShellCommandInput(request.Input) || !clientMapClearsKeyFiles(targets, home) {
		return false
	}
	if !filepath.IsAbs(cwd) {
		cwd = targets[hookpaths.CWDKey]
	}
	return !hookpaths.ActionMentionsNoWriteRole(command, cwd, home, dialect, targets) &&
		hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, dialect, targets)
}

// clientMapClearsKeyFiles reports whether the managed hook client, which
// resolves write operands as the real user behind ProtectHome, answered the
// call in full (a present map, neither truncated nor bounded) and placed no
// write operand in the user's ~/.ssh or DefenseClaw state folder or on a
// protected key file. targets is the map before connector scoping. The
// gateway cannot follow a link in that home itself, so without this answer a
// mention of the keys file keeps its block (rel-1-0-10:GAP-0843).
func clientMapClearsKeyFiles(targets map[string]string, home string) bool {
	if targets == nil || !filepath.IsAbs(home) ||
		targets[hookpaths.TruncatedKey] == "1" || targets[hookpaths.BudgetKey] == "1" {
		return false
	}
	protected := hookpaths.ProtectedAuthorizedKeysPaths(home)
	for _, physical := range clientResolvedPathTargets(targets) {
		if pathWithin(physical, filepath.Join(home, ".ssh")) || pathWithin(physical, filepath.Join(home, ".defenseclaw")) ||
			slices.Contains(protected, physical) {
			return false
		}
	}
	return true
}
