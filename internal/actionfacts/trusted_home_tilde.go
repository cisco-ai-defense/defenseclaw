// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// trustedPOSIXHomeLiteral is an ActiveHome that reads as the same path when
// written unquoted into a POSIX shell word: no whitespace, quoting,
// expansion, glob or tilde characters. A Windows drive home (C:/Users/alice)
// qualifies too, as in posixShellHome (GAP-0912).
var trustedPOSIXHomeLiteral = lazyMustCompile(`^(?:[A-Za-z]:)?/[A-Za-z0-9._@+/-]*$`)

// trustedPOSIXHomeRewrite has home-anchored operands replaced by ActiveHome.
type trustedPOSIXHomeRewrite struct {
	source string
	// tildeOperands maps each rewritten operand to its original home-path
	// spelling (including HOME parameter forms).
	tildeOperands map[string]string
	// homeGlobs is set when a $HOME or ${HOME} pattern was rewritten.
	homeGlobs bool
	// optionHomeValues is set when an option's attached $HOME value was
	// rewritten (`--work-tree=$HOME/.x`, GAP-2047 row d; `sort -o$HOME/.x`,
	// GAP-2152).
	optionHomeValues bool
}

// rewriteTrustedPOSIXHomeTilde replaces home-anchored operands of simple
// commands in a plain pipeline, and "~/..." file redirect
// targets (`echo x >> ~/.ssh/id_ed25519`, GAP-1666) with the trusted
// ActiveHome, the one expansion ActionFacts already resolves from it (see
// projectTrustedPOSIXHomeCatRead).
//
// The shell expands that tilde to $HOME, which ActiveHome is for the
// identity running the action, so the result is exact only while nothing in
// the input can have changed HOME first. The rewrite is therefore limited to
// commands with no assignments or other HOME mentions. Pipeline/list members
// have no redirects or dynamic words; the lone-command redirect handling is
// retained. "~user" forms and command names are never rewritten. The caller
// keeps the rewrite only when its parse is complete.
func rewriteTrustedPOSIXHomeTilde(source, activeHome string) (trustedPOSIXHomeRewrite, bool) {
	if !trustedPOSIXHomeLiteral.MatchString(activeHome) ||
		(!strings.Contains(source, "~") && !strings.Contains(source, "HOME") &&
			!strings.Contains(source, "USER") && !strings.Contains(source, "LOGNAME")) {
		return trustedPOSIXHomeRewrite{}, false
	}
	file, err := shellparse.ParsePOSIXErr(source)
	if err != nil || len(file.Stmts) == 0 {
		return trustedPOSIXHomeRewrite{}, false
	}
	binary, isBinary := file.Stmts[0].Cmd.(*syntax.BinaryCmd)
	colonAnd := isBinary && binary.Op == syntax.AndStmt
	var inert []bool
	if len(file.Stmts) != 1 || trustedHomeInertGroup(file.Stmts[0]) || colonAnd {
		var ok bool
		source, inert, ok = normalizeTrustedHomeInertList(file)
		if !ok {
			return trustedPOSIXHomeRewrite{}, false
		}
		file, err = shellparse.ParsePOSIXErr(source)
		if err != nil || len(file.Stmts) != len(inert) {
			return trustedPOSIXHomeRewrite{}, false
		}
	}
	var words []*syntax.Word
	collectRedirects := func(stmt *syntax.Stmt) bool {
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrIn, syntax.RdrClob:
				if literal, ok := firstLiteral(redirect.Word); ok && strings.HasPrefix(literal.Value, "~/") {
					words = append(words, redirect.Word)
				} else if _, anchored := homeAnchoredLiteralWord(redirect.Word); anchored &&
					(plainHomeRewriteWord(redirect.Word) || quotedPlainHomeRewriteWord(redirect.Word)) {
					// bash expands $HOME/${HOME} in a redirect target from
					// the same HOME as ~, as for the arguments (GAP-1773).
					words = append(words, redirect.Word)
				} else if _, user := userHomeRewriteWord(redirect.Word, activeHome); user {
					words = append(words, redirect.Word)
				}
			case syntax.DplOut, syntax.DplIn:
				// A descriptor copy or close (2>&1, >&-) names no file and
				// no home word (GAP-2225).
				if copied := projectPOSIXWord(redirect.Word); copied.Expands ||
					copied.Value != "-" && strings.Trim(copied.Value, "0123456789") != "" {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	// scripts holds the rewritten -c script of a shell that a find -exec
	// or an xargs runs (GAP-2304).
	scripts := map[*syntax.Word]string{}
	var collect func(*syntax.Stmt, bool) bool
	collect = func(stmt *syntax.Stmt, compound bool) bool {
		if stmt.Negated || stmt.Background || stmt.Coprocess {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if len(stmt.Redirs) != 0 || cmd.Op != syntax.Pipe {
				return false
			}
			return collect(cmd.X, true) && collect(cmd.Y, true)
		case *syntax.CallExpr:
			if len(cmd.Assigns) != 0 || len(cmd.Args) == 0 ||
				(compound && len(stmt.Redirs) != 0) {
				return false
			}
			for _, word := range cmd.Args {
				if _, user := userHomeRewriteWord(word, activeHome); !user && !staticHomeRewriteWord(word) {
					if _, option := optionHomeRewriteWord(word); !option {
						if _, ok := quotedOptionHomeRewrite(word, activeHome); !ok {
							return false
						}
					}
				}
			}
			words = append(words, cmd.Args[1:]...)
			for word, script := range embeddedShellScriptHomeRewrites(cmd.Args, activeHome) {
				scripts[word] = script
			}
			return collectRedirects(stmt)
		case nil:
			// A command-less redirect (`> ~/f`) is the ":" builtin with that
			// redirect (GAP-2076).
			return !compound && len(stmt.Redirs) != 0 && collectRedirects(stmt)
		default:
			return false
		}
	}
	targets := 0
	for index, stmt := range file.Stmts {
		if index < len(inert) && inert[index] {
			continue
		}
		if !collect(stmt, false) {
			return trustedPOSIXHomeRewrite{}, false
		}
		targets++
	}
	if targets != 1 {
		return trustedPOSIXHomeRewrite{}, false
	}
	sort.Slice(words, func(i, j int) bool { return words[i].Pos().Offset() < words[j].Pos().Offset() })
	var out strings.Builder
	last := 0
	rewrite := trustedPOSIXHomeRewrite{tildeOperands: map[string]string{}}
	for _, word := range words {
		if script, ok := scripts[word]; ok {
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString("'" + script + "'")
			last = end
			continue
		}
		if prefix, ok := findOptionHomeWord(word); ok {
			// `-o$HOME/...`: a short option's attached value (GAP-2152, the
			// -f path of BSD find, GAP-2135); `--work-tree=$HOME/...`: a long
			// option's value (GAP-2047).
			suffix, _ := homeAnchoredLiteralWord(&syntax.Word{Parts: word.Parts[1:]})
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString(prefix + activeHome + suffix)
			last = end
			rewrite.optionHomeValues = true
			continue
		}
		if suffix, user := userHomeRewriteWord(word, activeHome); user {
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString(activeHome + suffix)
			last = end
			rewrite.tildeOperands[activeHome+suffix] = source[start:end]
			continue
		}
		if suffix, ok := bareHomeWord(word); ok {
			// `find $HOME -type f -delete`, `"$HOME"/`: the home itself, as
			// a lone ~ is (GAP-2267).
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString(activeHome + suffix)
			last = end
			rewrite.tildeOperands[activeHome+suffix] = source[start:end]
			continue
		}
		if rest, option := optionHomeRewriteWord(word); option {
			// dd of=$HOME/f: only the home word after the key is respelled.
			suffix, _ := homeAnchoredLiteralWord(rest)
			start, end := int(rest.Pos().Offset()), int(rest.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString(activeHome + suffix)
			last = end
			rewrite.tildeOperands[activeHome+suffix] = source[start:end]
			continue
		}
		if respelled, ok := quotedOptionHomeRewrite(word, activeHome); ok {
			// "of=$HOME/f", 'of='$HOME/f: the whole word is respelled.
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			word := respelled.key + respelled.path
			if strings.Contains(respelled.key, "<") {
				// "f=<$HOME/f": a bare < would open a redirect.
				word = "'" + word + "'"
			}
			out.WriteString(word)
			last = end
			rewrite.tildeOperands[respelled.path] = "$HOME" + respelled.suffix
			continue
		}
		if suffix, ok := homeGlobRewriteWord(word); ok {
			// `rm -rf $HOME/.defenseclaw/*`: the shell expands HOME and
			// then the pattern, as for ~/ (GAP-2047).
			start, end := int(word.Pos().Offset()), int(word.End().Offset())
			if start < last || end > len(source) {
				return trustedPOSIXHomeRewrite{}, false
			}
			out.WriteString(source[last:start])
			out.WriteString(activeHome + suffix)
			last = end
			rewrite.homeGlobs = true
			continue
		}
		literal, ok := firstLiteral(word)
		if ok && strings.HasPrefix(literal.Value, "~") && literal.Value != "~" && !strings.HasPrefix(literal.Value, "~/") {
			// ~bob/f, ~root/f: another account's home, found by where the
			// active home sits (simpleOtherAccountHome, rel-1-0-10:GAP-0837).
			// A quoted part inside the prefix stops the expansion; a prefix
			// the active home cannot place stays as written.
			prefix, rest, slash := strings.Cut(literal.Value, "/")
			if other, found := simpleOtherAccountHome(prefix[1:], activeHome); found && (slash || len(word.Parts) == 1) {
				offset := int(literal.Pos().Offset())
				if offset < last || offset+len(prefix) > len(source) || source[offset:offset+len(prefix)] != prefix {
					return trustedPOSIXHomeRewrite{}, false
				}
				out.WriteString(source[last:offset])
				out.WriteString(other)
				last = offset + len(prefix)
				if len(word.Parts) == 1 && !strings.ContainsAny(literal.Value, `\*?[`) {
					tail := ""
					if slash {
						tail = "/" + rest
					}
					rewrite.tildeOperands[other+tail] = literal.Value
				}
				continue
			}
		}
		if !ok || (literal.Value != "~" && !strings.HasPrefix(literal.Value, "~/")) {
			if suffix, anchored := homeAnchoredLiteralWord(word); anchored &&
				(plainHomeRewriteWord(word) || quotedPlainHomeRewriteWord(word)) {
				start, end := int(word.Pos().Offset()), int(word.End().Offset())
				if start < last || end > len(source) {
					return trustedPOSIXHomeRewrite{}, false
				}
				out.WriteString(source[last:start])
				out.WriteString(activeHome + suffix)
				last = end
				rewrite.tildeOperands[activeHome+suffix] = source[start:end]
			}
			continue
		}
		offset := int(literal.Pos().Offset())
		if offset < last || offset >= len(source) || source[offset] != '~' {
			return trustedPOSIXHomeRewrite{}, false
		}
		out.WriteString(source[last:offset])
		out.WriteString(activeHome)
		last = offset + 1
		// A word that is one plain literal re-parses to exactly home+rest;
		// its path facts get the "~" spelling back.
		if len(word.Parts) == 1 && !strings.ContainsAny(literal.Value, `\*?[`) {
			rewrite.tildeOperands[activeHome+literal.Value[1:]] = literal.Value
		}
	}
	if last == 0 {
		return trustedPOSIXHomeRewrite{}, false
	}
	out.WriteString(source[last:])
	// A separate HOME, USER or LOGNAME mention outside a comment can change
	// what the rewritten operands name (GAP-2473).
	if scan := withoutShellComments(out.String(), syntax.LangPOSIX); strings.Contains(scan, "HOME") ||
		strings.Contains(scan, "USER") || strings.Contains(scan, "LOGNAME") {
		return trustedPOSIXHomeRewrite{}, false
	}
	rewrite.source = out.String()
	return rewrite, true
}

// homeNames is a set of the names HOME, USER and LOGNAME.
type homeNames uint8

// homeDeclOption reports a static declaration option that keeps the value
// as written: -x, -r, -g (or + to turn them off). -n makes a reference,
// -i, -l and -u rewrite the value and -a/-A make an array.
func homeDeclOption(value ArgumentFact) bool {
	if value.Expands || len(value.Value) < 2 || (value.Value[0] != '-' && value.Value[0] != '+') {
		return false
	}
	for _, letter := range value.Value[1:] {
		if !strings.ContainsRune("xrg", letter) {
			return false
		}
	}
	return true
}

// Only the GAP-0651 shapes count as inert list members: a bare ":" with no
// arguments, optionally with a static ">" or ">>" redirect, which stays in the
// normalized source so its write is still analyzed. "true" and every other
// command keep their own analysis, so "true && ..." stays a conditional flow.
func trustedHomeInertColon(stmt *syntax.Stmt) bool {
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 1 {
		return false
	}
	program := projectPOSIXWord(call.Args[0])
	if program.Expands || program.Value != ":" {
		return false
	}
	for _, redirect := range stmt.Redirs {
		if redirect.Op != syntax.RdrOut && redirect.Op != syntax.AppOut {
			return false
		}
		if target := projectPOSIXWord(redirect.Word); target.Expands {
			return false
		}
	}
	return true
}

func trustedHomeInertGroup(stmt *syntax.Stmt) bool {
	if stmt == nil || len(stmt.Redirs) != 0 || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return false
	}
	switch group := stmt.Cmd.(type) {
	case *syntax.Block:
		return len(group.Stmts) == 1 && trustedHomeInertColon(group.Stmts[0]) && len(group.Stmts[0].Redirs) == 0
	case *syntax.Subshell:
		return len(group.Stmts) == 1 && trustedHomeInertColon(group.Stmts[0]) && len(group.Stmts[0].Redirs) == 0
	default:
		return false
	}
}

// A colon succeeds unconditionally, so a colon AND target executes exactly
// like a list. Braces and subshells containing only a colon have no state to
// carry into the target command. Keep every other construct out of this proof.
// Inert members are written as "true" (a known no-op command for the parse);
// the returned mask marks them, one entry per statement of the result.
func normalizeTrustedHomeInertList(file *syntax.File) (string, []bool, bool) {
	var parts []string
	var inert []bool
	targets := 0
	printStmt := func(stmt *syntax.Stmt) (string, bool) {
		var buf bytes.Buffer
		if err := syntax.NewPrinter().Print(&buf, stmt); err != nil {
			return "", false
		}
		return buf.String(), true
	}
	for _, stmt := range file.Stmts {
		if trustedHomeInertGroup(stmt) {
			parts, inert = append(parts, "true"), append(inert, true)
			continue
		}
		if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok &&
			binary.Op == syntax.AndStmt && len(stmt.Redirs) == 0 &&
			trustedHomeInertColon(binary.X) && len(binary.X.Redirs) == 0 {
			stmt = binary.Y
			parts, inert = append(parts, "true"), append(inert, true)
		}
		colon := trustedHomeInertColon(stmt)
		if !colon {
			if _, ok := stmt.Cmd.(*syntax.CallExpr); !ok ||
				stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
				return "", nil, false
			}
			targets++
		}
		segment, ok := printStmt(stmt)
		if !ok || strings.Contains(segment, "\n") {
			return "", nil, false
		}
		if colon {
			if !strings.HasPrefix(segment, ":") {
				return "", nil, false
			}
			segment = "true" + segment[1:]
		}
		parts, inert = append(parts, segment), append(inert, colon)
	}
	if targets != 1 {
		return "", nil, false
	}
	source := strings.Join(parts, "; ")
	// The mask must line up with the statements the result parses into.
	reparsed, err := shellparse.ParsePOSIXErr(source)
	if err != nil || len(reparsed.Stmts) != len(inert) {
		return "", nil, false
	}
	return source, inert, true
}

func normalizeTrustedHomeInertListSource(source string) (string, []bool, bool) {
	file, err := shellparse.ParsePOSIXErr(source)
	if err != nil || file == nil || len(file.Stmts) == 0 {
		return "", nil, false
	}
	return normalizeTrustedHomeInertList(file)
}

func staticHomeRewriteWord(word *syntax.Word) bool {
	if plainHomeRewriteWord(word) {
		return true
	}
	if _, ok := bareHomeWord(word); ok {
		return true
	}
	if _, ok := findOptionHomeWord(word); ok {
		return true
	}
	if _, ok := homeGlobRewriteWord(word); ok {
		return true
	}
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.Lit, *syntax.SglQuoted, *syntax.DblQuoted:
		default:
			return false
		}
	}
	return true
}

// findOptionHomeWord reports an option word whose path value is attached
// and starts with a plain $HOME or ${HOME} and returns the option text
// before it: a short option cluster's value (`sort -o$HOME/.x`,
// `sort -o"$HOME/.x"`, GAP-2152; the -f path of BSD find, `-xf${HOME}/.x`,
// GAP-2135) or a long option's `=` value (`--work-tree=$HOME/.x`,
// `--work-tree="$HOME/.x"`, GAP-2047 row d). The shell expands that HOME,
// quoted or not, as in a separate word, so the value names the same path
// as `$HOME/.x`; which letter takes a value is the program's grammar.
func findOptionHomeWord(word *syntax.Word) (string, bool) {
	literal, ok := firstLiteral(word)
	if !ok || len(word.Parts) < 2 {
		return "", false
	}
	if !shortAttachedValueOption.MatchString(literal.Value) && !longAttachedValueOption.MatchString(literal.Value) {
		return "", false
	}
	rest := &syntax.Word{Parts: word.Parts[1:]}
	if _, anchored := homeAnchoredLiteralWord(rest); !anchored || !plainHomeRewriteWord(rest) {
		return "", false
	}
	switch typed := word.Parts[1].(type) {
	case *syntax.ParamExp:
	case *syntax.DblQuoted:
		// The quoted HOME reads the same unquoted once
		// plainHomeRewriteWord accepted its text.
		if len(typed.Parts) == 0 {
			return "", false
		}
		if _, home := typed.Parts[0].(*syntax.ParamExp); !home {
			return "", false
		}
	default:
		return "", false
	}
	return literal.Value, true
}

var (
	shortAttachedValueOption = regexp.MustCompile(`^-[A-Za-z]+$`)
	longAttachedValueOption  = regexp.MustCompile(`^--[A-Za-z][A-Za-z0-9-]*=$`)
)

// bareHomeWord reports a word that is the home directory itself through a
// plain HOME parameter: $HOME, ${HOME}, "$HOME", "${HOME}", each optionally
// followed by one "/" inside or outside the quotes. It returns that "/" or
// "". homeAnchoredLiteralWord needs a path below the home, so these words
// were never rewritten and a find from $HOME was not judged as one from ~
// (GAP-2267).
func bareHomeWord(word *syntax.Word) (string, bool) {
	if word == nil || len(word.Parts) == 0 || len(word.Parts) > 2 {
		return "", false
	}
	slash := func(part syntax.WordPart) bool {
		literal, ok := part.(*syntax.Lit)
		return ok && literal.Value == "/"
	}
	suffix := ""
	if len(word.Parts) == 2 {
		if !slash(word.Parts[1]) {
			return "", false
		}
		suffix = "/"
	}
	switch first := word.Parts[0].(type) {
	case *syntax.ParamExp:
		if !plainHomeParameter(first) {
			return "", false
		}
	case *syntax.DblQuoted:
		if first.Dollar || len(first.Parts) == 0 || len(first.Parts) > 2 ||
			!plainHomeParameter(first.Parts[0]) {
			return "", false
		}
		if len(first.Parts) == 2 {
			if suffix != "" || !slash(first.Parts[1]) {
				return "", false
			}
			suffix = "/"
		}
	default:
		return "", false
	}
	return suffix, true
}

// plainHomeRewriteWord reports a home-anchored word the rewrite writes back
// unquoted as ActiveHome plus its path. A quoted part ("$HOME/.x/y",
// "$HOME"/.x) reads the same unquoted only when its text holds no blank,
// pattern or other shell character, so only such a part is taken
// (GAP-2047). The unquoted text beside it is written back as it stands,
// so a brace after the quotes (`"$HOME/.defenseclaw/"{installer,hooks}`)
// still expands as the shell expands it (GAP-2047 pod check19).
func plainHomeRewriteWord(word *syntax.Word) bool {
	if _, ok := homeAnchoredLiteralWord(word); !ok {
		return false
	}
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit, *syntax.ParamExp:
		case *syntax.SglQuoted:
			if !trustedPOSIXQuotedHomeText.MatchString(typed.Value) {
				return false
			}
		case *syntax.DblQuoted:
			for _, inner := range typed.Parts {
				if literal, ok := inner.(*syntax.Lit); ok && !trustedPOSIXQuotedHomeText.MatchString(literal.Value) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// quotedPlainHomeRewriteWord reports a home word that starts with a
// double-quoted "$HOME" or "${HOME}" ("$HOME/...", "$HOME"/..., and
// "$HOME"'/...' with literal or single-quoted parts after it) whose path
// needs no quoting, so the unquoted ActiveHome spelling of the rewrite
// names exactly the same path: the shell removes the quotes (GAP-1773).
func quotedPlainHomeRewriteWord(word *syntax.Word) bool {
	if word == nil || len(word.Parts) == 0 {
		return false
	}
	if _, quoted := word.Parts[0].(*syntax.DblQuoted); !quoted {
		return false
	}
	for _, part := range word.Parts[1:] {
		switch typed := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			// "$HOME"/.defenseclaw/"config.yaml": literal text only.
			for _, quoted := range typed.Parts {
				if _, literal := quoted.(*syntax.Lit); !literal {
					return false
				}
			}
		default:
			return false
		}
	}
	suffix, anchored := homeAnchoredLiteralWord(word)
	return anchored && trustedPOSIXHomeLiteral.MatchString(suffix)
}

// userHomeRewriteWord reports a word that names a path below the home
// through the user name, /home/$USER/... or "/Users/${LOGNAME}/..." (quoted
// or not), when the literal parent directory plus the ActiveHome base name
// is ActiveHome, and returns that path below the home. bash expands $USER
// from the same login as HOME; when the two disagree the word names another
// user's home, so reading it as ActiveHome errs only toward a write fact of
// the active home, never away from one (GAP-2269).
func userHomeRewriteWord(word *syntax.Word, activeHome string) (string, bool) {
	if word == nil || len(word.Parts) == 0 || !strings.HasPrefix(activeHome, "/") {
		return "", false
	}
	var prefix, suffix strings.Builder
	params := 0
	text := func(value string) {
		if params == 0 {
			prefix.WriteString(value)
		} else {
			suffix.WriteString(value)
		}
	}
	param := func(part syntax.WordPart) bool {
		if !plainNamedParameter(part, "USER") && !plainNamedParameter(part, "LOGNAME") {
			return false
		}
		params++
		return true
	}
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit:
			text(typed.Value)
		case *syntax.SglQuoted:
			if typed.Dollar {
				return "", false
			}
			text(typed.Value)
		case *syntax.ParamExp:
			if !param(typed) {
				return "", false
			}
		case *syntax.DblQuoted:
			if typed.Dollar {
				return "", false
			}
			for _, quoted := range typed.Parts {
				switch value := quoted.(type) {
				case *syntax.Lit:
					text(value.Value)
				case *syntax.ParamExp:
					if !param(value) {
						return "", false
					}
				default:
					return "", false
				}
			}
		default:
			return "", false
		}
	}
	parent, below := prefix.String(), suffix.String()
	if params != 1 || !strings.HasSuffix(parent, "/") || parent+path.Base(activeHome) != activeHome ||
		!trustedPOSIXHomeLiteral.MatchString(parent) || !strings.HasPrefix(below, "/") || below == "/" ||
		!trustedPOSIXHomeLiteral.MatchString(below) {
		return "", false
	}
	return below, true
}

// trustedPOSIXQuotedHomeText is quoted path text that reads the same
// unquoted (trustedPOSIXHomeLiteral without its leading slash).
var trustedPOSIXQuotedHomeText = regexp.MustCompile(`^[A-Za-z0-9._@+/-]*$`)

// homeGlobRewriteWord reports an unquoted $HOME or ${HOME} followed by
// plain literal text that holds a pathname pattern (`$HOME/.defenseclaw/*`)
// and returns that text. The shell expands HOME first and then the
// pattern, so ActiveHome plus the same text names the same files.
func homeGlobRewriteWord(word *syntax.Word) (string, bool) {
	if word == nil || len(word.Parts) < 2 {
		return "", false
	}
	var suffix strings.Builder
	switch first := word.Parts[0].(type) {
	case *syntax.ParamExp:
		if !plainHomeParameter(first) {
			return "", false
		}
	case *syntax.DblQuoted:
		// `"$HOME/.defenseclaw/"*`, `"$HOME"/.defenseclaw/*`: HOME and
		// plain path text inside the quotes read the same unquoted, and
		// the pattern stays outside them (pod check17 row c).
		if first.Dollar || len(first.Parts) == 0 || len(first.Parts) > 2 ||
			!plainHomeParameter(first.Parts[0]) {
			return "", false
		}
		if len(first.Parts) == 2 {
			literal, ok := first.Parts[1].(*syntax.Lit)
			if !ok || !trustedPOSIXHomeLiteral.MatchString(literal.Value) {
				return "", false
			}
			suffix.WriteString(literal.Value)
		}
	default:
		return "", false
	}
	for _, part := range word.Parts[1:] {
		literal, ok := part.(*syntax.Lit)
		if !ok {
			return "", false
		}
		suffix.WriteString(literal.Value)
	}
	text := suffix.String()
	if !strings.HasPrefix(text, "/") || !strings.ContainsAny(text, "*?[") ||
		strings.ContainsAny(text, "\\~\x00$`") {
		return "", false
	}
	return text, true
}

func firstLiteral(word *syntax.Word) (*syntax.Lit, bool) {
	if word == nil || len(word.Parts) == 0 {
		return nil, false
	}
	literal, ok := word.Parts[0].(*syntax.Lit)
	return literal, ok
}

// respellTrustedPOSIXHomeTilde gives the path facts of rewritten operands
// back their "~" spelling (Value and Normalized), as a partial parse of the
// original text records them, while Resolved keeps the ActiveHome path, so
// rules that match a home path by its spelling keep matching it. A static
// redirect target of those commands gets the same spelling, so it still
// names its path fact: the owners that tie a redirect to the path it writes
// compare the two values, and without it a lone `echo k >> ~/.ssh/
// authorized_keys` lost its finding while the absolute and chained forms
// kept theirs (GAP-0892, GAP-0894, GAP-0896).
func respellTrustedPOSIXHomeTilde(facts *Facts, commandIDs map[int64]struct{}, tildeOperands map[string]string) {
	if facts == nil || len(tildeOperands) == 0 {
		return
	}
	for index := range facts.Commands {
		command := &facts.Commands[index]
		if _, ok := commandIDs[command.ID]; !ok || command.Dialect != DialectPOSIX {
			continue
		}
		for redirectIndex := range command.Redirects {
			redirect := &command.Redirects[redirectIndex]
			if spelling, ok := tildeOperands[redirect.Target]; ok && !redirect.Expands {
				redirect.Target = spelling
			}
		}
	}
	for index := range facts.Paths {
		path := &facts.Paths[index]
		if _, ok := commandIDs[path.CommandID]; !ok || path.Flavor != PathFlavorPOSIX {
			continue
		}
		spelling, ok := tildeOperands[path.Value]
		if !ok {
			continue
		}
		if path.Resolved == "" && DriveSlashPath(path.Value) {
			// Git Bash on Windows: the trusted home is a drive path
			// (C:/Users/x) that the POSIX resolver leaves unresolved. It is
			// the home the shell expands ~ to, so the operand resolves to
			// it, as on Linux and macOS (GAP-2304, GAP-2122 Windows leg).
			path.Resolved = path.Value
			continue
		}
		if path.Resolved != path.Value {
			continue
		}
		path.Value = spelling
		path.Normalized = spelling
		path.Absolute = false
	}
}

// embeddedShellScriptHomeRewrites rewrites the single-quoted -c script of a
// POSIX shell that a find -exec/-execdir/-ok/-okdir or an xargs runs
// (`find /tmp -maxdepth 0 -exec sh -c 'rm -rf ~/.defenseclaw/hooks' \;`).
// That shell expands its own "~" to the HOME it inherits, which the outer
// rewrite proves unchanged, so the script gets the same rewrite as a
// top-level command (GAP-2304). A script that does not rewrite, or whose
// rewrite holds a single quote, is left as it is.
func embeddedShellScriptHomeRewrites(args []*syntax.Word, activeHome string) map[*syntax.Word]string {
	if len(args) < 4 {
		return nil
	}
	program, ok := firstLiteral(args[0])
	if !ok || len(args[0].Parts) != 1 {
		return nil
	}
	switch path.Base(program.Value) {
	case "find", "xargs":
	default:
		return nil
	}
	var rewrites map[*syntax.Word]string
	for index := 3; index < len(args); index++ {
		option, optionOK := firstLiteral(args[index-1])
		shell, shellOK := firstLiteral(args[index-2])
		if !optionOK || !shellOK || len(args[index-1].Parts) != 1 || len(args[index-2].Parts) != 1 ||
			option.Value != "-c" {
			continue
		}
		switch path.Base(shell.Value) {
		case "sh", "bash", "dash", "ksh", "mksh", "ash":
		default:
			continue
		}
		if len(args[index].Parts) != 1 {
			continue
		}
		quoted, isQuoted := args[index].Parts[0].(*syntax.SglQuoted)
		if !isQuoted || quoted.Dollar || !strings.Contains(quoted.Value, "~") {
			continue
		}
		rewrite, rewritten := rewriteTrustedPOSIXHomeTilde(quoted.Value, activeHome)
		if !rewritten || strings.Contains(rewrite.source, "'") {
			continue
		}
		if rewrites == nil {
			rewrites = map[*syntax.Word]string{}
		}
		rewrites[args[index]] = rewrite.source
	}
	return rewrites
}

// quotedOptionHome is an option word the trusted-home rewrite respells
// whole: the key, the active home and the path below it.
type quotedOptionHome struct {
	key, path, suffix string
}

// quotedOptionHomeRewrite reads an option word whose key or home word is
// quoted ("of=$HOME/f", 'of='$HOME/f, "of="${HOME}/f), which
// optionHomeRewriteWord does not split, as the key and the path under
// activeHome it writes (GAP-2399). The respelled word must stay a plain
// literal path.
func quotedOptionHomeRewrite(word *syntax.Word, activeHome string) (quotedOptionHome, bool) {
	if _, plain := optionHomeRewriteWord(word); plain {
		return quotedOptionHome{}, false
	}
	key, suffix, ok := optionHomeAnchoredPath(word)
	if !ok {
		return quotedOptionHome{}, false
	}
	path := strings.TrimRight(activeHome, "/") + suffix
	if !trustedPOSIXHomeLiteral.MatchString(path) {
		return quotedOptionHome{}, false
	}
	return quotedOptionHome{key: key, path: path, suffix: suffix}, true
}

// resolveTrustedDriveHomePaths resolves the POSIX path facts that name the
// trusted home or a path in it in drive-letter slash form
// ("C:/Users/x/.defenseclaw/hooks"). That is the spelling ~ and $HOME take
// in a Git Bash parse on Windows, and the POSIX resolver leaves it
// unresolved because it does not start with "/", so every check that reads
// the resolved path saw no path at all (GAP-2304, GAP-2122 Windows leg).
// The path resolves to itself, cleaned, as an absolute ~ operand does on
// Linux and macOS. A relative operand resolves against the working
// directory (C:\Users\x\.defenseclaw\hooks after cd ~/.defenseclaw/hooks,
// read in slash form), as the POSIX resolver joins it with a "/" working
// directory on Linux and macOS (T6D16: cd ~/.defenseclaw/hooks && find
// -exec cat {} \; -delete). Only a result in the trusted home is
// resolved; other paths are left as they are.
func resolveTrustedDriveHomePaths(facts *Facts) {
	if facts == nil || !DriveSlashPath(facts.ActiveHome) {
		return
	}
	home := strings.TrimRight(path.Clean(facts.ActiveHome), "/")
	inHome := func(cleaned string) bool {
		return strings.EqualFold(cleaned, home) || strings.HasPrefix(strings.ToLower(cleaned), strings.ToLower(home)+"/")
	}
	cwd := strings.ReplaceAll(facts.CWD, `\`, "/")
	if !DriveSlashPath(cwd) || !inHome(path.Clean(cwd)) {
		cwd = ""
	}
	for index := range facts.Paths {
		fact := &facts.Paths[index]
		if fact.Flavor != PathFlavorPOSIX || fact.Resolved != "" || fact.Value == "" ||
			strings.ContainsAny(fact.Value, "*?[{$`") {
			continue
		}
		cleaned := ""
		switch {
		case DriveSlashPath(fact.Value):
			cleaned = path.Clean(fact.Value)
		case cwd != "" && posixRelativeOperand(fact.Value):
			cleaned = path.Join(path.Clean(cwd), fact.Value)
		}
		if cleaned == "" || !inHome(cleaned) {
			continue
		}
		fact.Resolved = cleaned
	}
}

// posixRelativeOperand reports a plain relative POSIX operand ("." or
// "hooks/x"): no root, home, drive, Windows separator or option spelling.
func posixRelativeOperand(value string) bool {
	return value != "" && !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "~") &&
		!strings.HasPrefix(value, "-") && !strings.ContainsAny(value, `\:`)
}

// DriveSlashPath reports a drive-letter path in slash form
// ("C:/Users/x/..."): the trusted Windows home, and the paths in it, as a
// Git Bash parse spells them. It is an absolute POSIX path for that shell
// (GAP-2304, GAP-2122 Windows leg).
func DriveSlashPath(value string) bool {
	return len(value) >= 3 && value[1] == ':' && value[2] == '/' &&
		(value[0] >= 'A' && value[0] <= 'Z' || value[0] >= 'a' && value[0] <= 'z')
}
