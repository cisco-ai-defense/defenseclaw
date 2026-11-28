// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// ruleReadableHome is the user home the home-relative path rules read in a
// path: /root, /home/<word> and /Users/<word>. A home of another shape (a
// dotted or hyphenated account name, a directory-service name, a home under
// another root) is invisible to those rules, so the same credential file
// that is judged by its name elsewhere would be judged by no rule in it. A
// Windows drive home is never listed here: the rules read the folder names
// in one letter case and Windows reads them in any.
var ruleReadableHome = regexp.MustCompile(`^(?:/root|/home/\w+|/Users/\w+)$`)

// activeHomeAsTilde spells the active home in text as ~, which every
// home-relative path rule reads, when the rules cannot read the home as it
// is. The file the caller owns is then judged by the same rule as the same
// name under a home of the usual shape. Only the home as a whole path prefix
// is respelled: not a longer name, not a path that merely ends in it. A
// drive-letter home is read in the forward-slash spelling the path facts
// give, and compared as Windows compares names: without regard to letter
// case, in any script, and through upper case, so an account name such as an
// accented one matches its other case and a dotless i matches i.
func activeHomeAsTilde(text, home string) string {
	return respellActiveHome(text, home, false)
}

// respellActiveHome is activeHomeAsTilde with the Windows name comparison
// also available for a POSIX home (foldPOSIX), for a host whose file system
// names a file in any letter case (see pathCaseFoldHost).
func respellActiveHome(text, home string, foldPOSIX bool) string {
	home = strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")
	windows := actionfacts.DriveLetterPath(home + "/")
	if len(home) < 2 || !windows && (home[0] != '/' || ruleReadableHome.MatchString(home)) {
		return text
	}
	needle := home + "/"
	find := func(from int) (int, int) {
		offset := strings.Index(text[from:], needle)
		if offset < 0 {
			return -1, -1
		}
		return from + offset, from + offset + len(needle)
	}
	if windows || foldPOSIX {
		find = func(from int) (int, int) { return indexFoldedPrefix(text, needle, from) }
	}
	var out strings.Builder
	last := 0
	for from := 0; ; {
		start, end := find(from)
		if start < 0 {
			break
		}
		// The match ends after the slash that closes the home; the home
		// itself ends one byte earlier.
		from = end - 1
		if start > 0 && (strings.IndexByte("_.-/~$}", text[start-1]) >= 0 || asciiAlphanumeric(text[start-1])) {
			continue
		}
		out.WriteString(text[last:start])
		out.WriteByte('~')
		last = from
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

// indexFoldedPrefix finds needle in text from byte offset from, comparing
// letters as a Windows file system does (see windowsLetterEqual), and returns
// the byte span of the match in text (which can differ in length from needle)
// or -1, -1. A match begins with the ASCII drive letter of needle, so most
// positions are rejected on one byte.
func indexFoldedPrefix(text, needle string, from int) (int, int) {
	first := asciiLower(needle[0])
	for start := from; start < len(text); start++ {
		if asciiLower(text[start]) != first {
			continue
		}
		if length, ok := foldedPrefixLength(text[start:], needle); ok {
			return start, start + length
		}
	}
	return -1, -1
}

// foldedPrefixLength reports whether text starts with needle letter for letter
// under windowsLetterEqual, and the byte length of that prefix of text.
func foldedPrefixLength(text, needle string) (int, bool) {
	end := 0
	for _, want := range needle {
		if end >= len(text) {
			return 0, false
		}
		got, size := utf8.DecodeRuneInString(text[end:])
		if got == utf8.RuneError && size == 1 || !windowsLetterEqual(got, want) {
			return 0, false
		}
		end += size
	}
	return end, true
}

// windowsLetterEqual reports whether two letters of a Windows name are the same
// letter. Windows compares names through upper case, so a letter that
// upper-cases to the same letter as another is that letter even when Unicode
// simple case folding does not group them (dotless i and i). Letters grouped by
// simple case folding stay equal, as they always were here.
func windowsLetterEqual(a, b rune) bool {
	if a == b || unicode.ToUpper(a) == unicode.ToUpper(b) {
		return true
	}
	for folded := unicode.SimpleFold(a); folded != a; folded = unicode.SimpleFold(folded) {
		if folded == b {
			return true
		}
	}
	return false
}

func asciiLower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func asciiAlphanumeric(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

// relativeHomeWritesAsTilde spells, in text, each relative operand that the
// facts prove the call writes, appends to or deletes in the caller's home as
// the same file under ~ (cp /tmp/x .aws/credentials from the home reads as
// cp /tmp/x ~/.aws/credentials). The home-relative path rules read a file in
// the home only through a home spelling (~, $HOME, /home/<word>), so the same
// write with a relative operand, or after a cd into the home, was judged by
// none of them: PATH-AWS-CREDS blocked the ~/ spelling and allowed the
// relative one (substrate-1:GAP-0697). The rules that read the path facts
// already judge the resolved file, so the respelling changes only what those
// text rules read.
//
// Only an exact reading counts: the facts must be complete, and an operand
// read in another folder its command may run in (OtherFolderReading), in a
// folder the call does not give (UnresolvedFolder), or through a link is left
// as written; those keep their own tiers. A partial call is judged here by the
// pass of each of its simple commands, whose folder the walk gives. Each
// spelling of the operand in text is respelled; the call writes that file, so
// a second mention of the same word cannot add a finding the write does not
// already earn. A word of command, the shell text of the call, that spells
// the operand with quotes (.aws/"credentials", ".aws/credentials") is
// respelled whole in text, as written there or JSON-escaped, without them: a
// quoted ~ is no home to the shell, nor to the rules (substrate-1:GAP-0700).
//
// On a Windows host a POSIX shell's call (Git Bash) runs under the drive
// home and the path facts place its relative operand there, in the Windows
// flavor; the home was read only in its POSIX shape, so the relative write
// of a home file stayed allowed there while its ~/ spelling was judged
// (substrate-1:GAP-1168..1173). Such a call's operand is respelled the same
// way, its home compared as Windows compares names (relativeHomeWindowsBelow).
func relativeHomeWritesAsTilde(text, command string, facts actionfacts.Facts) string {
	home := strings.TrimRight(facts.ActiveHome, "/")
	windowsHome := runtime.GOOS == "windows" && facts.Parse.Dialect == actionfacts.DialectPOSIX &&
		actionfacts.DriveLetterPath(facts.ActiveHome)
	if windowsHome {
		home = strings.TrimRight(strings.ReplaceAll(facts.ActiveHome, `\`, "/"), "/")
	}
	if text == "" || !facts.Authoritative() || len(home) < 2 || !windowsHome && home[0] != '/' {
		return text
	}
	spellings := map[string]string{}
	for _, candidate := range facts.Paths {
		switch candidate.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
		default:
			continue
		}
		value := candidate.Value
		flavorOK := candidate.Flavor == actionfacts.PathFlavorPOSIX ||
			windowsHome && candidate.Flavor == actionfacts.PathFlavorWindows && !strings.Contains(value, `\`)
		if candidate.Linked || candidate.OtherFolderReading() || candidate.UnresolvedFolder() ||
			!flavorOK || value == "" || strings.ContainsAny(value[:1], "/~$") {
			continue
		}
		below, ok := strings.CutPrefix(candidate.Resolved, home+"/")
		if windowsHome {
			below, ok = relativeHomeWindowsBelow(candidate.Resolved, home)
		}
		if !ok || below == "" || !homeRelativeLiteral(below) {
			continue
		}
		spellings[value] = "~/" + below
	}
	if len(spellings) == 0 {
		return text
	}
	if strings.ContainsAny(command, `'"`) {
		text = respellQuotedShellWords(text, command, spellings)
	}
	for value, spelling := range spellings {
		text = respellShellWord(text, value, spelling)
	}
	return text
}

// relativeHomeWindowsBelow is the part of resolved, a placed Windows path,
// below home, a drive home in the forward-slash spelling, in forward slashes:
// the names are compared as Windows compares them (foldedPrefixLength).
func relativeHomeWindowsBelow(resolved, home string) (string, bool) {
	resolved = strings.ReplaceAll(resolved, `\`, "/")
	length, ok := foldedPrefixLength(resolved, home+"/")
	if !ok {
		return "", false
	}
	return resolved[length:], true
}

// respellQuotedShellWords replaces in text each mention of an argument or
// redirect word of command that has a quoted part and whose literal value is
// a key of spellings with its spelling; text may hold command JSON-escaped
// (a hook's tool input). A word with an expansion or an escape is left as
// written; a command the parser does not read leaves text unchanged.
func respellQuotedShellWords(text, command string, spellings map[string]string) string {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(shellparse.Reader(command), "")
	if err != nil {
		return text
	}
	consider := func(word *syntax.Word) {
		if word == nil {
			return
		}
		value, ok := quotedLiteralWord(word)
		if !ok {
			return
		}
		spelling, ok := spellings[value]
		start, end := int(word.Pos().Offset()), int(word.End().Offset())
		if !ok || start < 0 || end <= start || end > len(command) {
			return
		}
		raw := command[start:end]
		text = strings.ReplaceAll(text, raw, spelling)
		if escaped := strings.ReplaceAll(raw, `"`, `\"`); escaped != raw {
			text = strings.ReplaceAll(text, escaped, spelling)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.CallExpr:
			for _, word := range node.Args {
				consider(word)
			}
		case *syntax.Redirect:
			consider(node.Word)
		}
		return true
	})
	return text
}

// quotedLiteralWord returns the value of word when it is made of literal
// parts only, at least one of them quoted, with no escape.
func quotedLiteralWord(word *syntax.Word) (string, bool) {
	var value strings.Builder
	quoted := false
	literal := func(lit string) bool {
		value.WriteString(lit)
		return !strings.Contains(lit, `\`)
	}
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			if !literal(part.Value) {
				return "", false
			}
		case *syntax.SglQuoted:
			if part.Dollar || !literal(part.Value) {
				return "", false
			}
			quoted = true
		case *syntax.DblQuoted:
			if part.Dollar {
				return "", false
			}
			for _, inner := range part.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok || !literal(lit.Value) {
					return "", false
				}
			}
			quoted = true
		default:
			return "", false
		}
	}
	return value.String(), quoted
}

// homeRelativeLiteral reports whether below, a clean path under the home, is
// one shell word with no quoting: the names the path rules read.
func homeRelativeLiteral(below string) bool {
	for _, segment := range strings.Split(below, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return strings.IndexFunc(below, func(r rune) bool { return !shellLiteralRune(r, "/._-+@%,:") }) < 0
}

// shellLiteralRune reports a rune a shell reads literally in a word: an ASCII
// letter or digit, or one of punct.
func shellLiteralRune(r rune, punct string) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(punct, r)
}

// respellShellWord replaces in text each occurrence of word that stands as a
// whole shell word or operand (after a blank, a quote, a redirect, an
// operator or an option key's "="; before a blank, a quote, a redirect or an
// operator) with spelling.
func respellShellWord(text, word, spelling string) string {
	var out strings.Builder
	last := 0
	for from := 0; from < len(text); {
		offset := strings.Index(text[from:], word)
		if offset < 0 {
			break
		}
		start, end := from+offset, from+offset+len(word)
		from = start + 1
		if start > 0 && strings.IndexByte(" \t\n'\"<>=;&|(", text[start-1]) < 0 ||
			end < len(text) && strings.IndexByte(" \t\r\n'\"<>;&|)", text[end]) < 0 {
			continue
		}
		out.WriteString(text[last:start])
		out.WriteString(spelling)
		last, from = end, end
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}
