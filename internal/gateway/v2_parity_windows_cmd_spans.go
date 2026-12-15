// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// cmdProgramWord finds a word that starts cmd.exe in an agent's shell
// command: cmd or cmd.exe, bare or with a (single- or double-quoted) path,
// %ComSpec% and PowerShell's $env:ComSpec / ${env:ComSpec}, at the start of
// the command or of a statement, after the PowerShell call operator & or a
// pipe.
var cmdProgramWord = lazyregexp.New(`(?i)(?:^|[\s;|&(){}])(?:"[^"\r\n]*?[\\/]|'[^'\r\n]*?[\\/]|"|'|[^\s"';|&(){}]*[\\/])?(?:cmd(?:\.exe)?|\$\{?env:comspec\}?|%comspec%)["']?`)

// cmdOuterReading is a grammar the outer shell may read a command with. A
// Windows tool call does not say which shell runs it (Codex names its
// PowerShell tool Bash, shell_command may be Git Bash), so a cmd program word
// counts when any reading runs it: a text span hides it only when every
// reading hides it (over-block, never under-block; checker it10 RV10-1).
type cmdOuterReading int

const (
	cmdReadingPowerShell cmdOuterReading = iota
	cmdReadingGitBash
	cmdReadingCMD
)

// cmdTextSpan is a part of a shell command the outer shell reads as text,
// not as a statement: a terminated quoted word, a # comment, a PowerShell
// <# #> block comment or here-string. runs marks a quoted word that is itself
// run as a command line (any string of a powershell/pwsh/Invoke-Expression
// statement, a string after a bash/sh -c flag); args marks a Start-Process
// -ArgumentList string, which is the command line of the program it starts.
//
// expands marks a span whose $(...) (and Git Bash `...`) bodies run: a
// double-quoted word or an unquoted Git Bash here-document body. heredoc
// marks a Git Bash here-document body, whose runs (fed to a shell) and
// cmdFeed (fed to cmd.exe) are set from its command line (checker it11
// RV11-1). argvRuns marks a Git Bash double-quoted word whose command
// substitution holds a here-document and whose output is the argv or input
// of a launcher, an unknown program, a shell or cmd (env "$(cat <<EOF)"):
// the bodies of those here-documents are read as run by a shell and cmd
// (GAP-2539).
type cmdTextSpan struct {
	start, end       int
	inner            string
	runs, args       bool
	expands, heredoc bool
	cmdFeed          bool
	argvRuns         bool
	subs             []string
	hasSubs          bool
}

func cmdSingleQuote(r rune, reading cmdOuterReading) bool {
	switch reading {
	case cmdReadingCMD:
		return false
	case cmdReadingPowerShell:
		// PowerShell also reads the typographic single quotes as quotes.
		return r == '\'' || r == '‘' || r == '’' || r == '‚' || r == '‛'
	}
	return r == '\''
}

func cmdDoubleQuote(r rune, reading cmdOuterReading) bool {
	if reading == cmdReadingPowerShell {
		return r == '"' || r == '“' || r == '”' || r == '„'
	}
	return r == '"'
}

// cmdQuotedWord reads the quoted word that starts at i. ok is false when no
// quote starts there or the word is not terminated: an unterminated quote is
// not text, the scan goes on (RV10-1). In the Git Bash reading a $(...)
// inside a double-quoted word is a command substitution that bash parses on
// its own, so a quote inside it (or inside a here-document it opens) does
// not end the word (pod it17: git commit -m "$(cat <<'EOF' ... "cmd //c"
// ... EOF )" was read as two words and the mention blocked). budget bounds
// that nested reading; past it the word ends at the next quote as before.
func cmdQuotedWord(command string, i int, reading cmdOuterReading, budget *int) (end int, inner string, ok bool) {
	open, size := utf8.DecodeRuneInString(command[i:])
	single, double := cmdSingleQuote(open, reading), cmdDoubleQuote(open, reading)
	if !single && !double {
		return 0, "", false
	}
	closes := func(r rune) bool {
		if single {
			return cmdSingleQuote(r, reading)
		}
		return cmdDoubleQuote(r, reading)
	}
	for j := i + size; j < len(command); {
		r, w := utf8.DecodeRuneInString(command[j:])
		if double && j+w < len(command) &&
			((reading == cmdReadingPowerShell && r == '`') || (reading == cmdReadingGitBash && r == '\\')) {
			_, next := utf8.DecodeRuneInString(command[j+w:])
			j += w + next
			continue
		}
		if double && reading == cmdReadingPowerShell && r == '$' && j+1 < len(command) && command[j+1] == '(' &&
			budget != nil && *budget > 0 {
			if end, ok := cmdPowerShellSubexpressionEnd(command, j+2, budget); ok {
				j = end
				continue
			}
		}
		if closes(r) {
			if reading == cmdReadingPowerShell && j+w < len(command) {
				if r2, w2 := utf8.DecodeRuneInString(command[j+w:]); closes(r2) {
					j += w + w2 // PowerShell '' or "" inside the word.
					continue
				}
			}
			inner = command[i+size : j]
			if single && reading == cmdReadingPowerShell {
				inner = managed.PowerShellLiteralValue(inner)
			}
			return j + w, inner, true
		}
		j += w
	}
	return 0, "", false
}

// cmdPowerShellSubexpressionEnd returns the offset after the ) that closes
// the PowerShell $(...) of a double-quoted string whose body starts at
// start: strings, backtick escapes, comments and nested parentheses inside
// it are skipped as PowerShell parses them. ok is false when it does not
// close (or the budget runs out).
func cmdPowerShellSubexpressionEnd(command string, start int, budget *int) (int, bool) {
	depth := 1
	for j := start; j < len(command); {
		*budget--
		if *budget <= 0 {
			return 0, false
		}
		c := command[j]
		tokenStart := j == 0 || strings.IndexByte(" \t\r\n;|&(){}", command[j-1]) >= 0
		switch {
		case c == '`':
			j += 2
			continue
		case c == '#' && tokenStart:
			k := strings.IndexByte(command[j:], '\n')
			if k < 0 {
				return 0, false
			}
			*budget -= k
			j += k
			continue
		case c == '<' && j+1 < len(command) && command[j+1] == '#':
			k := strings.Index(command[j+2:], "#>")
			if k < 0 {
				return 0, false
			}
			*budget -= k
			j += k + 4
			continue
		case c == '\'' || c == '"':
			end, _, ok := cmdQuotedWord(command, j, cmdReadingPowerShell, budget)
			if !ok {
				return 0, false
			}
			*budget -= end - j
			j = end
			continue
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return j + 1, true
			}
		}
		j++
	}
	return 0, false
}

// cmdExpansionInertCommands never run an argument or hand standard input to
// one, so an expansion among their arguments (cd "$REPO", echo "$X") names
// no receiver.
var cmdExpansionInertCommands = map[string]bool{
	"cd": true, "pushd": true, "echo": true, "printf": true, "test": true, "[": true, "[[": true,
	"mkdir": true, "ls": true, "rm": true, "cp": true, "mv": true, "touch": true, "export": true,
	"true": true, "false": true, ":": true,
}

// cmdHeredocTextConsumers read standard input as text and never run it, so a
// shell or cmd word among their arguments is a pattern or a title, not a
// receiver (GAP-2530).
var cmdHeredocTextConsumers = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "wc": true, "head": true, "tail": true,
	"cut": true, "tr": true, "cat": true, "tac": true, "tee": true, "diff": true, "nl": true,
	"fold": true, "fmt": true, "rev": true, "base64": true, "od": true, "xxd": true, "jq": true,
	"md5sum": true, "sha1sum": true, "sha256sum": true, "gh": true,
}

// cmdGitMessageStatement reports git commit, tag or notes (past -C and -c
// with their values and other options).
func cmdGitMessageStatement(args []string) bool {
	if strings.TrimSuffix(strings.ToLower(args[0]), ".exe") != "git" {
		return false
	}
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-C" || a == "-c":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a == "commit" || a == "tag" || a == "notes"
		}
	}
	return false
}

// cmdTextConsumerStatement reports whether args (command word first) runs
// a known text consumer that cannot run its input.
func cmdTextConsumerStatement(args []string) bool {
	name := strings.TrimSuffix(strings.ToLower(args[0]), ".exe")
	if !cmdHeredocTextConsumers[name] {
		return false
	}
	if name == "gh" {
		if len(args) < 2 {
			return false
		}
		switch args[1] {
		case "pr", "issue", "release", "api", "gist":
		default:
			return false
		}
	}
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "--pre") || strings.HasPrefix(a, "--pager") {
			return false
		}
	}
	return true
}

// cmdTextSpans scans command for the parts the outer shell reads as text in
// one reading. Spans are in order and do not overlap. Git Bash uses the shared
// single-parse shellparse AST (cmdTextSpansGitBashAST); PowerShell and CMD
// use the lightweight quote/comment/here-string scan below.
func cmdTextSpans(command string, reading cmdOuterReading) (spans []cmdTextSpan, stops bool) {
	if reading == cmdReadingGitBash {
		return cmdTextSpansGitBashAST(command), false
	}
	return cmdTextSpansNonBash(command, reading)
}

func cmdTextSpansNonBash(command string, reading cmdOuterReading) (spans []cmdTextSpan, stops bool) {
	nestBudget := 8*len(command) + 1<<16
	stopParsing := -1
	commentSeparators := " \t\r\n;|&(){}"
	commentStart := func(i int) bool {
		return i == 0 || strings.IndexByte(commentSeparators, command[i-1]) >= 0
	}
	n := len(command)
	for i := 0; i < n; {
		c := command[i]
		switch {
		case (reading == cmdReadingPowerShell && c == 0x60 || reading == cmdReadingCMD && c == 0x5e) && i+1 < n:
			i += 2
			continue
		case reading == cmdReadingPowerShell && c == 0x24 && i+1 < n && command[i+1] == 0x24:
			i += 2
			continue
		case reading == cmdReadingPowerShell && c == 0x24 && i+1 < n && command[i+1] == 0x7b:
			j := i + 2
			for j < n && command[j] != 0x7d {
				if command[j] == 0x60 {
					j++
				}
				j++
			}
			if j < n {
				i = j + 1
				continue
			}
		case reading == cmdReadingPowerShell && c == 0x2d && strings.HasPrefix(command[i:], "--%") &&
			(i == 0 || command[i-1] == 0x20 || command[i-1] == 0x09) &&
			(i+3 == n || strings.IndexByte(" \t\r\n", command[i+3]) >= 0):
			stopParsing = n
			if k := strings.IndexAny(command[i:], "\r\n|"); k >= 0 {
				stopParsing = i + k
			}
		case reading == cmdReadingPowerShell && c == 0x3c && i+1 < n && command[i+1] == 0x3c && i >= stopParsing &&
			(i == 0 || strings.IndexByte(" \t\r\n;|&(){}", command[i-1]) >= 0):
			return spans, true
		case reading == cmdReadingPowerShell && c == 0x3c && i+1 < n && command[i+1] == 0x23:
			if end := strings.Index(command[i+2:], "#>"); end >= 0 {
				stop := i + 2 + end + 2
				spans = append(spans, cmdTextSpan{start: i, end: stop, inner: command[i+2 : stop-2]})
				i = stop
				continue
			}
		case reading == cmdReadingPowerShell && c == 0x40 && i+2 < n && (command[i+1] == 0x27 || command[i+1] == 0x22) &&
			(command[i+2] == 0x0a || command[i+2] == 0x0d):
			closing := "\n" + string(command[i+1]) + "@"
			if end := strings.Index(command[i+2:], closing); end >= 0 {
				stop := i + 2 + end + len(closing)
				spans = append(spans, cmdTextSpan{start: i, end: stop, inner: command[i+2 : i+2+end]})
				i = stop
				continue
			}
		case reading == cmdReadingPowerShell && c == 0x23 && commentStart(i):
			end := strings.IndexAny(command[i:], "\r\n")
			if end < 0 {
				end = n - i
			}
			spans = append(spans, cmdTextSpan{start: i, end: i + end, inner: command[i : i+end]})
			i += end
			continue
		case c == 0x22 || c == 0x27 || c >= utf8.RuneSelf:
			if end, inner, ok := cmdQuotedWord(command, i, reading, &nestBudget); ok {
				if reading == cmdReadingPowerShell && c == 0x22 && cmdPowerShellSubexpressionStops(inner) {
					return spans, true
				}
				spans = append(spans, cmdTextSpan{start: i, end: end, inner: inner, expands: c == 0x22})
				i = end
				continue
			}
		}
		i++
	}
	cmdMarkRunStrings(command, spans)
	return spans, false
}

// cmdPowerShellSubexpressionStops reports a $(...) of the double-quoted
// PowerShell string inner with a << that starts a token outside its quotes,
// which PowerShell cannot parse. One level is read (linear).
func cmdPowerShellSubexpressionStops(inner string) bool {
	if !strings.Contains(inner, "<<") {
		return false
	}
	for _, sub := range cmdSubexpressions(inner, cmdReadingPowerShell) {
		for i := 0; i < len(sub); i++ {
			c := sub[i]
			tokenStart := i == 0 || strings.IndexByte(" \t\r\n;|&(){}", sub[i-1]) >= 0
			switch {
			case c == '`':
				i++
			case c == '#' && tokenStart:
				// A comment: a << in it is text.
				if k := strings.IndexByte(sub[i:], '\n'); k >= 0 {
					i += k
				} else {
					i = len(sub)
				}
			case c == '<' && i+1 < len(sub) && sub[i+1] == '#':
				if k := strings.Index(sub[i+2:], "#>"); k >= 0 {
					i += k + 3
				} else {
					i = len(sub)
				}
			case c == '\'' || c == '"':
				if end, _, ok := cmdQuotedWord(sub, i, cmdReadingPowerShell, nil); ok {
					i = end - 1
				}
			case c == '<' && i+1 < len(sub) && sub[i+1] == '<' && tokenStart:
				return true
			}
		}
	}
	return false
}

// cmdBodyEnds lists, in order, where the outer shell of reading ends the
// statement a cmd call is in, so a cmd /c body stops there and is not read
// again as the rest of the command (checker it11 RV11-2): ; | and newlines
// outside text spans and escapes, also && in PowerShell and a & that is not
// part of a redirection in Git Bash. The cmd reading lists none: cmd's own
// & | stay in the body.
func cmdBodyEnds(command string, spans []cmdTextSpan, reading cmdOuterReading) []int {
	if reading == cmdReadingCMD {
		return nil
	}
	escape := byte('`')
	if reading == cmdReadingGitBash {
		escape = '\\'
	}
	var ends []int
	k := 0
	for i := 0; i < len(command); i++ {
		if k < len(spans) && i == spans[k].start {
			i = spans[k].end - 1
			k++
			continue
		}
		switch c := command[i]; {
		case c == escape:
			i++
		case reading == cmdReadingPowerShell && c == '-' && strings.HasPrefix(command[i:], "--%") &&
			(i == 0 || command[i-1] == ' ' || command[i-1] == '\t'):
			// The stop-parsing tail goes verbatim to the program up to
			// the line end or a pipe: its ; is cmd's text.
			if k := strings.IndexAny(command[i:], "\r\n|"); k >= 0 {
				i += k - 1
			} else {
				i = len(command)
			}
		case c == ';' || c == '|' || c == '\r' || c == '\n':
			ends = append(ends, i)
		case c == '&' && reading == cmdReadingPowerShell:
			if i+1 < len(command) && command[i+1] == '&' {
				ends = append(ends, i)
			}
		case c == '&':
			redirect := i > 0 && (command[i-1] == '>' || command[i-1] == '<') ||
				i+1 < len(command) && command[i+1] == '>'
			if !redirect {
				ends = append(ends, i)
			}
		}
	}
	return ends
}

// cmdShellWord names the shell a word starts: "ps" for PowerShell and
// Invoke-Expression, whose strings run as command lines, "sh" for a POSIX
// shell, whose -c (also -lc, -ic, ...) string runs.
func cmdShellWord(word string) string {
	w := strings.ToLower(strings.Trim(word, `"'`))
	if k := strings.LastIndexAny(w, `\/`); k >= 0 {
		w = w[k+1:]
	}
	switch strings.TrimSuffix(w, ".exe") {
	case "powershell", "pwsh", "iex", "invoke-expression":
		return "ps"
	case "bash", "sh", "zsh", "dash", "ksh":
		return "sh"
	}
	return ""
}

var cmdShellRunFlag = lazyregexp.New(`^-[a-zA-Z]*c[a-zA-Z]*$`)

func cmdArgumentListWord(word string) bool {
	word = strings.TrimSuffix(word, ":")
	name, dashed := strings.CutPrefix(word, "-")
	return dashed && name != "" && (strings.HasPrefix("argumentlist", name) || name == "args")
}

// cmdMarkRunStrings sets runs and args on spans in one pass over command: a
// span runs when its statement (up to ; | or a newline) has a PowerShell or
// Invoke-Expression word before it, or a POSIX shell word and a -c flag
// cluster (RV10-1); a -c of another program (grep -c, rg -c) is no runner
// (RV10-2). args: the word before it is -ArgumentList (or a prefix, -Args),
// or a comma after an args span.
func cmdMarkRunStrings(command string, spans []cmdTextSpan) {
	ps, sh, shRun := false, false, false
	lastWord, wordStart := "", -1
	finish := func(end int) {
		if wordStart < 0 {
			return
		}
		word := command[wordStart:end]
		wordStart = -1
		switch cmdShellWord(word) {
		case "ps":
			ps = true
		case "sh":
			sh = true
		default:
			if sh && cmdShellRunFlag.MatchString(word) {
				shRun = true
			}
		}
		lastWord = strings.ToLower(word)
	}
	k := 0
	for i := 0; i < len(command); {
		if k < len(spans) && i == spans[k].start {
			finish(i)
			if !spans[k].heredoc {
				spans[k].runs = ps || shRun
				spans[k].args = cmdArgumentListWord(lastWord) || (lastWord == "," && k > 0 && spans[k-1].args)
			}
			lastWord = "\x00"
			i = spans[k].end
			k++
			continue
		}
		switch c := command[i]; {
		case c == ';' || c == '|' || c == '\n' || c == '\r':
			finish(i)
			ps, sh, shRun, lastWord = false, false, false, ""
		case c == ',':
			finish(i)
			lastWord = ","
		case strings.IndexByte(" \t(){}&=@", c) >= 0:
			finish(i)
		default:
			if wordStart < 0 {
				wordStart = i
			}
		}
		i++
	}
}

// cmdSpanAt returns the span that holds pos (binary search: spans are in
// order and do not overlap).
func cmdSpanAt(spans []cmdTextSpan, pos int) (cmdTextSpan, bool) {
	k, _ := slices.BinarySearchFunc(spans, pos, func(span cmdTextSpan, pos int) int {
		if span.end <= pos {
			return -1
		}
		return 1
	})
	if k < len(spans) && spans[k].start <= pos {
		return spans[k], true
	}
	return cmdTextSpan{}, false
}

// cmdFirstSpanFrom returns the index of the first span that starts at or
// after pos.
func cmdFirstSpanFrom(spans []cmdTextSpan, pos int) int {
	k, _ := slices.BinarySearchFunc(spans, pos, func(span cmdTextSpan, pos int) int {
		if span.start < pos {
			return -1
		}
		return 1
	})
	return k
}

// cmdStatementBreaks lists, in order, the ; | and newline bytes outside the
// text spans: the statement ends of the outer shell.
func cmdStatementBreaks(command string, spans []cmdTextSpan) []int {
	var breaks []int
	k := 0
	for i := 0; i < len(command); i++ {
		if k < len(spans) && i == spans[k].start {
			i = spans[k].end - 1
			k++
			continue
		}
		switch command[i] {
		case ';', '|', '\r', '\n':
			breaks = append(breaks, i)
		}
	}
	return breaks
}
