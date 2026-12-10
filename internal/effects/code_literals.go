// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "strings"

// maxCanonicalCode bounds the inline code CanonicalCodeLiterals rewrites; the
// inline-code readers read no longer code.
const maxCanonicalCode = 16 << 10

// codeLanguage names the literal grammar of an inline-code interpreter.
func codeLanguage(program string) string {
	switch {
	case program == "python" || program == "python3" || strings.HasPrefix(program, "python3.") || strings.HasPrefix(program, "python2"):
		return "python"
	case program == "perl" || isVersionedPerlProgram(program):
		return "perl"
	case program == "ruby":
		return "ruby"
	case program == "node" || program == "nodejs":
		return "node"
	}
	return ""
}

// CanonicalCodeLiterals rewrites the string literals of an interpreter's
// inline code that the language spells other than with a plain quote to the
// plain quoted spelling of the same value: Perl q(...) and qq(...) (any
// bracket pair or punctuation delimiter), Ruby %q(...) and %Q(...), Python
// string prefixes (r b u f and their two-letter forms; a raw string's
// backslashes doubled) and JavaScript backtick strings. A literal that
// interpolates (an f-string with a brace, a backtick string with ${, qq or %Q
// text holding a double quote) or whose value the plain spelling cannot hold
// is left as written; comments and plain strings are copied unchanged.
//
// The language's literal grammar is data: both inline-code readers (the
// effects inlineCode and the hookpaths literal writer reader) read the code
// through this one function, so a path or a mode spelled q(>) or r'...' is the
// plain literal every writer pattern already proves (rel-1-0-10 GAP-2334
// perl q(), GAP-2335 python r'...').
func CanonicalCodeLiterals(program, code string) string {
	lang := codeLanguage(program)
	if lang == "" || len(code) > maxCanonicalCode || !strings.ContainsAny(code, "qQ%rRbBuUfF`") {
		return code
	}
	var out strings.Builder
	changed := false
	for i := 0; i < len(code); {
		c := code[i]
		// A comment runs to the end of the line.
		if end := codeCommentEnd(lang, code, i); end > i {
			out.WriteString(code[i:end])
			i = end
			continue
		}
		if lang == "perl" {
			if end := perlQuoteLikeEnd(code, i); end > i {
				out.WriteString(code[i:end])
				i = end
				continue
			}
		}
		if lit, next, ok := canonicalLiteralAt(lang, code, i); ok {
			out.WriteString(lit)
			changed = changed || lit != code[i:next]
			i = next
			continue
		}
		if c == '\'' || c == '"' || (c == '`' && lang == "node") {
			end := plainQuotedEnd(lang, code, i)
			out.WriteString(code[i:end])
			i = end
			continue
		}
		out.WriteByte(c)
		i++
	}
	if !changed {
		return code
	}
	return out.String()
}

// codeIdentByte reports a byte of an identifier: ASCII letters, digits and
// _, and every byte of a UTF-8 sequence (Perl's use utf8, Python 3 and Ruby
// take non-ASCII identifiers: sub éq{...} is a sub, not a q{} literal).
func codeIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// codeCommentEnd is the end of a comment that starts at code[i], or i.
func codeCommentEnd(lang, code string, i int) int {
	switch {
	case lang == "node" && strings.HasPrefix(code[i:], "//"):
	case lang == "node" && strings.HasPrefix(code[i:], "/*"):
		if end := strings.Index(code[i+2:], "*/"); end >= 0 {
			return i + 2 + end + 2
		}
		return len(code)
	case lang != "node" && code[i] == '#':
		// Perl's $#array and ${#} are no comment.
		if lang == "perl" && i > 0 && (code[i-1] == '$' || code[i-1] == '{') {
			return i
		}
	default:
		return i
	}
	if nl := strings.IndexByte(code[i:], '\n'); nl >= 0 {
		return i + nl
	}
	return len(code)
}

// plainQuotedEnd is the end of the plain quoted literal at code[i] (a Python
// triple quote included), or the end of the code when it is left open.
func plainQuotedEnd(lang, code string, i int) int {
	q := code[i]
	if lang == "python" && strings.HasPrefix(code[i:], strings.Repeat(string(q), 3)) {
		if end := strings.Index(code[i+3:], strings.Repeat(string(q), 3)); end >= 0 {
			return i + 3 + end + 3
		}
		return len(code)
	}
	for j := i + 1; j < len(code); j++ {
		switch code[j] {
		case '\\':
			j++
		case q:
			return j + 1
		}
	}
	return len(code)
}

// canonicalLiteralAt reads a literal of the language's other spellings at
// code[i]: its plain spelling (or its text as written when it has none),
// the index after it and true; false when no such literal starts there.
func canonicalLiteralAt(lang, code string, i int) (string, int, bool) {
	if i > 0 && (codeIdentByte(code[i-1]) || code[i-1] == '$' || code[i-1] == '@' || code[i-1] == '&') {
		return "", 0, false
	}
	switch lang {
	case "python":
		return pythonPrefixedLiteral(code, i)
	case "perl":
		if code[i] != 'q' || i > 0 && (code[i-1] == '>' || code[i-1] == '{' || code[i-1] == '%' || code[i-1] == ':' || code[i-1] == '\'') {
			return "", 0, false // ->q method, {q} key, %q hash, Pkg::q and Pkg'q names
		}
		interp := strings.HasPrefix(code[i:], "qq")
		start := i + 1
		if interp {
			start++
		}
		j := start
		for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
			j++
		}
		if j < len(code) && code[j] == '#' && j > start {
			return "", 0, false // q #...# needs the delimiter right after q
		}
		return delimitedLiteral(code, i, j, interp)
	case "ruby":
		if code[i] != '%' || i+1 >= len(code) || code[i+1] != 'q' && code[i+1] != 'Q' {
			return "", 0, false
		}
		return delimitedLiteral(code, i, i+2, code[i+1] == 'Q')
	case "node":
		if code[i] != '`' {
			return "", 0, false
		}
		end := plainQuotedEnd(lang, code, i)
		if end > len(code) || end-i < 2 || code[end-1] != '`' {
			return "", 0, false
		}
		text := code[i+1 : end-1]
		if strings.Contains(text, "${") || strings.ContainsAny(text, "\\\n") {
			return code[i:end], end, true
		}
		return plainQuote(text, code[i:end]), end, true
	}
	return "", 0, false
}

// pythonPrefixedLiteral reads r'...', b"...", rb'...', f"..." and the other
// legal prefix spellings (any case) at code[i].
func pythonPrefixedLiteral(code string, i int) (string, int, bool) {
	j := i
	for j < len(code) && j-i < 2 && strings.IndexByte("rRbBuUfF", code[j]) >= 0 {
		j++
	}
	if j == i || j >= len(code) || code[j] != '\'' && code[j] != '"' {
		return "", 0, false
	}
	prefix := strings.ToLower(code[i:j])
	switch prefix {
	case "r", "u", "b", "f", "br", "rb", "fr", "rf":
	default:
		return "", 0, false
	}
	end := plainQuotedEnd("python", code, j)
	q := code[j]
	if end-j < 2 || code[end-1] != q || strings.HasPrefix(code[j:], strings.Repeat(string(q), 3)) {
		return code[i:end], end, true // left open, or a triple quote: as written
	}
	text := code[j+1 : end-1]
	if strings.Contains(prefix, "f") && strings.ContainsAny(text, "{}") {
		return code[i:end], end, true
	}
	if strings.Contains(prefix, "r") {
		// A raw string keeps its backslashes; the plain spelling escapes them.
		// A raw string holding its own quote (r'\'') has no plain spelling here.
		if strings.ContainsRune(strings.ReplaceAll(text, `\\`, ""), rune(q)) {
			return code[i:end], end, true
		}
		text = strings.ReplaceAll(text, `\`, `\\`)
	}
	return string(q) + text + string(q), end, true
}

// perlDelimiters are the delimiters Perl q// and Ruby %q() take here: the
// bracket pairs and the punctuation that is never an operator right after q.
const perlDelimiters = "([{</!|~^:.+*-@%,"

// delimitedLiteral reads q(...)-style text whose delimiter is code[j]: a
// bracket pair nests, any other delimiter ends at its next unescaped copy.
// interp is qq / %Q (the text interpolates as a double-quoted string does).
func delimitedLiteral(code string, i, j int, interp bool) (string, int, bool) {
	if j >= len(code) || strings.IndexByte(perlDelimiters, code[j]) < 0 {
		return "", 0, false
	}
	k := perlDelimitedEnd(code, j)
	if k < 0 {
		// Left open: the rest is copied as written (one scan, not one per
		// later q).
		return code[i:], len(code), true
	}
	text := code[j+1 : k]
	if strings.Contains(text, `\`) || strings.ContainsRune(text, '\n') {
		return code[i : k+1], k + 1, true
	}
	if interp {
		if strings.Contains(text, `"`) {
			return code[i : k+1], k + 1, true
		}
		return `"` + text + `"`, k + 1, true
	}
	return plainQuote(text, code[i:k+1]), k + 1, true
}

// plainQuote is text as a plain non-interpolating literal: single quotes, or
// double quotes when the text holds a single quote and no $ @ or double quote
// (so no language reads it differently); asWritten when neither fits.
func plainQuote(text, asWritten string) string {
	if !strings.Contains(text, "'") {
		return "'" + text + "'"
	}
	if !strings.ContainsAny(text, `"$@#{`) {
		return `"` + text + `"`
	}
	return asWritten
}

// perlQuoteLikeEnd is the end of a Perl pattern, transliteration, command or
// word-list quote-like at code[i] (m// s/// tr/// y/// qr// qx// qw//), or i:
// its text is a pattern or a command, never a literal to rewrite, so it is
// copied as written.
func perlQuoteLikeEnd(code string, i int) int {
	if i > 0 && (codeIdentByte(code[i-1]) || strings.IndexByte("$@&%{>", code[i-1]) >= 0) {
		return i
	}
	var parts, j int
	switch rest := code[i:]; {
	case strings.HasPrefix(rest, "tr"):
		parts, j = 2, i+2
	case strings.HasPrefix(rest, "qr") || strings.HasPrefix(rest, "qx") || strings.HasPrefix(rest, "qw"):
		parts, j = 1, i+2
	case code[i] == 's' || code[i] == 'y':
		parts, j = 2, i+1
	case code[i] == 'm':
		parts, j = 1, i+1
	default:
		return i
	}
	for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
		j++
	}
	if j >= len(code) || code[j] == ',' || strings.IndexByte(perlDelimiters, code[j]) < 0 {
		return i
	}
	for p := 0; p < parts; p++ {
		end := perlDelimitedEnd(code, j)
		if end < 0 {
			return len(code)
		}
		if p+1 == parts {
			return end + 1
		}
		if code[j] != code[end] {
			// A bracketed first part: the second has its own delimiters.
			j = end + 1
			for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
				j++
			}
			if j >= len(code) || strings.IndexByte(perlDelimiters, code[j]) < 0 {
				return j
			}
			continue
		}
		j = end // the closing delimiter opens the second part
	}
	return j
}

// perlDelimitedEnd is the index of the delimiter that closes the text opened
// by code[j] (a bracket pair nests), or -1 when the text is left open.
func perlDelimitedEnd(code string, j int) int {
	open := code[j]
	closer := open
	if k := strings.IndexByte("([{<", open); k >= 0 {
		closer = ")]}>"[k]
	}
	depth := 0
	for k := j + 1; k < len(code); k++ {
		switch code[k] {
		case '\\':
			k++
		case closer:
			if depth == 0 {
				return k
			}
			depth--
		case open:
			if open != closer {
				depth++
			}
		}
	}
	return -1
}
