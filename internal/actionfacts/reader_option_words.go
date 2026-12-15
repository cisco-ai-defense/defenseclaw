// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// Option words of a content search the reader does not model
// (rel-1-0-10:GAP-2404). GNU grep takes any unique prefix of a long option
// (--incl is --include), and an option word whose text comes from a variable
// ($i=*.env, --include="$X", a bare "$X" beside the file-selection options)
// is known only at run time. Which files such a search reads cannot be told
// from the text, so when the call also spells a credentials-file pattern
// (*.env, .git-credentials) it is marked unmodeled: the unresolved-body
// reading (EvaluationFailureUnresolvedBody), the alert of every pack, never
// a block. A search that spells no credentials file, or whose option words
// are all literal and whole, marks nothing.

// grepLongOptions are the long options of GNU grep, which getopt_long also
// takes as any unique prefix.
var grepLongOptions = []string{
	"after-context", "basic-regexp", "before-context", "binary", "binary-files", "byte-offset",
	"color", "colour", "context", "count", "dereference-recursive", "devices", "directories",
	"exclude", "exclude-dir", "exclude-from", "extended-regexp", "file", "files-with-matches",
	"files-without-match", "fixed-strings", "help", "ignore-case", "include", "initial-tab",
	"invert-match", "label", "line-buffered", "line-number", "line-regexp", "max-count",
	"no-filename", "no-ignore-case", "no-messages", "null", "null-data", "only-matching",
	"perl-regexp", "quiet", "recursive", "regexp", "silent", "text", "version", "with-filename",
	"word-regexp",
}

// grepFileSelection are the grep options that choose which files are read.
var grepFileSelection = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"include": true, "exclude": true, "exclude-from": true, "exclude-dir": true,
		"recursive": true, "dereference-recursive": true, "file": true,
	}
})

// rgFileSelection are the rg options that choose which files are read.
var rgFileSelection = sync.OnceValue(func() map[string]bool {
	return map[string]bool{"glob": true, "iglob": true, "type": true, "type-add": true}
})

// rgLongOptionTakesValue reports an rg long option other than the file
// selection ones whose value is the next word.
func rgLongOptionTakesValue(name string) bool {
	switch name {
	case "regexp", "file", "max-count", "after-context", "before-context", "context", "encoding",
		"threads", "max-columns", "replace", "type-not", "max-depth", "max-filesize", "sort", "sortr":
		return true
	}
	return false
}

// grepLongOption resolves the name of a --name word of grep as getopt_long
// does: the option itself, or the one option it is a proper prefix of.
// abbreviated says it was a prefix; ok is false for no or several options.
func grepLongOption(name string) (option string, abbreviated, ok bool) {
	var found string
	for _, candidate := range grepLongOptions {
		if candidate == name {
			return candidate, false, true
		}
		if strings.HasPrefix(candidate, name) {
			if found != "" {
				return "", false, false
			}
			found = candidate
		}
	}
	return found, found != "", found != ""
}

// readerOptionWordsUnmodeledIn is readerOptionWordsUnmodeled for the command
// text of a call and for the text of each reading of it (a bash -c, sh -c or
// eval body the walk read), so a search wrapped in a shell body is marked as
// the bare search is.
func readerOptionWordsUnmodeledIn(command string, readings []SimpleCommand) bool {
	if readerOptionWordsUnmodeled(command) {
		return true
	}
	for _, reading := range readings {
		if reading.Text != "" && reading.Text != command && readerOptionWordsUnmodeled(reading.Text) {
			return true
		}
	}
	return false
}

// readerOptionWordsUnmodeled reports a grep or rg call of the command text
// whose option words the reader does not model, in a call that spells a
// credentials-file pattern. Every such word is a long option (--) or holds an
// expansion ($, a backquote), so a text with none is not parsed; the words are
// read for a credentials-file name only once a call has such a word.
func readerOptionWordsUnmodeled(command string) bool {
	if command == "" || len(command) > maxCommandBytes || !strings.Contains(command, "grep") && !strings.Contains(command, "rg") {
		return false
	}
	if !strings.Contains(command, "--") && !strings.ContainsAny(command, "$`") {
		return false
	}
	file, ok := shellparse.Parse(command)
	if !ok {
		return false
	}
	unmodeled := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && !unmodeled && readerCallOptionWordsUnmodeled(call.Args) {
			unmodeled = true
		}
		return !unmodeled
	})
	if !unmodeled {
		return false
	}
	credential := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Word:
			credential = credential || credentialPatternText(wordLiteralText(n))
		case *syntax.Assign:
			credential = credential || n.Value != nil && credentialPatternText(wordLiteralText(n.Value))
		}
		return !credential
	})
	return credential
}

// readerCallOptionWordsUnmodeled reads the words of one simple command.
func readerCallOptionWordsUnmodeled(args []*syntax.Word) bool {
	if len(args) < 2 {
		return false
	}
	program := strings.ToLower(args[0].Lit())
	if slashed := strings.LastIndexAny(program, `/\`); slashed >= 0 {
		program = program[slashed+1:]
	}
	program = strings.TrimSuffix(program, ".exe")
	grep := program == "grep" || program == "egrep" || program == "fgrep" || program == "ggrep"
	if !grep && program != "rg" && program != "ripgrep" {
		return false
	}
	selects, fromVariable := false, false
	// valueNext: the next word is the value of a file-selection option;
	// skipNext: of another option (a pattern, a count).
	valueNext, skipNext := false, false
	for _, word := range args[1:] {
		prefix, expanded := wordLiteralPrefix(word)
		if prefix == "--" && !expanded {
			break
		}
		if skipNext {
			skipNext = false
			continue
		}
		if valueNext {
			valueNext = false
			if expanded {
				fromVariable = true
			}
			continue
		}
		switch {
		case expanded && prefix == "":
			// The word is known only at run time: it may be an option.
			fromVariable = true
		case strings.HasPrefix(prefix, "--"):
			name, _, hasValue := strings.Cut(prefix[2:], "=")
			if !hasValue && expanded {
				// --$NAME: the option itself comes from a variable.
				fromVariable = true
				continue
			}
			if grep {
				option, abbreviated, known := grepLongOption(name)
				if !known {
					continue
				}
				if grepFileSelection()[option] {
					selects = true
					if abbreviated {
						return true
					}
					if hasValue && expanded {
						fromVariable = true
					}
					valueNext = !hasValue && option != "recursive" && option != "dereference-recursive"
					continue
				}
				skipNext = !hasValue && searchOptionConsumesValue("grep", "--"+option)
				continue
			}
			if rgFileSelection()[name] {
				selects = true
				if hasValue && expanded {
					fromVariable = true
				}
				valueNext = !hasValue
				continue
			}
			skipNext = !hasValue && rgLongOptionTakesValue(name)
		case strings.HasPrefix(prefix, "-") && expanded:
			// -$X, -r$X: option letters from a variable. After a letter
			// that takes a value the variable is that value (-e$X, -A$N,
			// -m$N, -f$F): a pattern or a count from a variable selects no
			// file; a glob or type of rg (-g$X, -t$X) does.
			letters := prefix[1:]
			if grep {
				if at := strings.IndexAny(letters, "efmABCdD"); at >= 0 {
					selects = selects || strings.ContainsAny(letters[:at], "rR")
					continue
				}
				fromVariable = true
				selects = selects || strings.ContainsAny(letters, "rR")
				continue
			}
			if at := strings.IndexAny(letters, "gtefmABCEjMrT"); at >= 0 {
				if strings.IndexByte("gt", letters[at]) >= 0 {
					selects, fromVariable = true, true
				}
				continue
			}
			fromVariable = true
		case strings.HasPrefix(prefix, "-") && len(prefix) > 1:
			letters := prefix[1:]
			if grep {
				if at := strings.IndexAny(letters, "efmABCdD"); at >= 0 {
					// The rest of the word, or the next word, is the value.
					letters, skipNext = letters[:at], at == len(letters)-1
				}
				if strings.ContainsAny(letters, "rR") {
					selects = true
				}
				continue
			}
			if at := strings.IndexAny(letters, "gtefmABCEjMrT"); at >= 0 {
				if strings.IndexByte("gt", letters[at]) >= 0 {
					selects = true
					valueNext = at == len(letters)-1
				} else {
					skipNext = at == len(letters)-1
				}
			}
		}
	}
	return selects && fromVariable
}

// wordLiteralPrefix is the literal text of a word up to its first expansion,
// quotes removed, and whether it has an expansion.
func wordLiteralPrefix(word *syntax.Word) (prefix string, expanded bool) {
	var b strings.Builder
	var walk func(parts []syntax.WordPart) bool
	walk = func(parts []syntax.WordPart) bool {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !walk(p.Parts) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	complete := walk(word.Parts)
	return b.String(), !complete
}

// wordLiteralText is every literal piece of a word, quotes removed.
func wordLiteralText(word *syntax.Word) string {
	var b strings.Builder
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				walk(p.Parts)
			default:
				b.WriteByte(' ')
			}
		}
	}
	walk(word.Parts)
	return b.String()
}

// credentialPatternText reports a word that names a credentials file, as a
// name or a glob of one (*.env, --exclude=.git-credentials).
func credentialPatternText(text string) bool {
	for _, field := range strings.Fields(text) {
		if _, value, ok := strings.Cut(field, "="); ok && strings.HasPrefix(field, "-") {
			field = value
		}
		field = strings.TrimLeft(field, "!*?")
		field = strings.NewReplacer("*", "", "?", "", "[", "", "]", "").Replace(field)
		if field != "" && credentialFileValue(field) {
			return true
		}
	}
	return false
}
