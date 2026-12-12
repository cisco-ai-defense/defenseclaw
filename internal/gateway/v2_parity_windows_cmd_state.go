// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
)

// cmdSubexpressions returns the bodies a double-quoted word runs: each
// $(...) (one pass with a stack; an unclosed one runs to the end), and in
// the Git Bash reading each `...`.
func cmdSubexpressions(inner string, reading cmdOuterReading) []string {
	var subs []string
	var open []int // body start of each open (, -1 for a plain one
	for i := 0; i < len(inner); i++ {
		if len(open) > 0 && (inner[i] == '\'' || inner[i] == '"') {
			// A quoted word inside a $(...) is text of it: a ) there does
			// not close it (pod it17); an unterminated one is scanned on.
			if end, _, ok := cmdQuotedWord(inner, i, reading, nil); ok {
				i = end - 1
				continue
			}
		}
		switch inner[i] {
		case '(':
			if i > 0 && inner[i-1] == '$' {
				open = append(open, i+1)
			} else {
				open = append(open, -1)
			}
		case ')':
			if len(open) > 0 {
				start := open[len(open)-1]
				open = open[:len(open)-1]
				if start >= 0 {
					subs = append(subs, inner[start:i])
				}
			}
		}
	}
	for _, start := range open {
		if start >= 0 {
			subs = append(subs, inner[start:])
		}
	}
	if reading == cmdReadingGitBash {
		parts := strings.Split(inner, "`")
		for k := 1; k < len(parts); k += 2 {
			subs = append(subs, parts[k])
		}
	}
	return subs
}

var (
	cmdSwitchWord = lazyregexp.New(`(?i)^/{1,2}[a-z](?::\S*)?$`)
	cmdRunWord    = lazyregexp.New(`(?i)^/{1,2}[ck]`)
	// cmdStartProcessWord: Start-Process (or its aliases) right before the
	// program word cmd.
	cmdStartProcessWord = lazyregexp.New(`(?i)(?:^|[\s;|&(){}])(?:start-process|saps|start)\s+(?:-filepath\s+)?["']?$`)
)

// cmdSwitchRunBody reads the switch run of a cmd.exe command line (after the
// program word, or the start of a Start-Process argument string) and returns
// the text after its /c or /k (also //c, //k from Git Bash), or false when
// another word comes first: then cmd runs no body.
func cmdSwitchRunBody(rest string) (string, bool) {
	for {
		trimmed := strings.TrimLeft(rest, " \t")
		if trimmed == "" {
			return "", false
		}
		end := strings.IndexAny(trimmed, " \t\r\n")
		if end < 0 {
			end = len(trimmed)
		}
		word := trimmed[:end]
		if word == "--%" {
			// PowerShell's stop-parsing token: the rest goes verbatim to
			// cmd (checker it11 note K01).
			rest = trimmed[end:]
			continue
		}
		if loc := cmdRunWord.FindStringIndex(word); loc != nil {
			after := word[loc[1]:]
			if after == "" || after[0] == '"' || after[0] == '\'' {
				return trimmed[loc[1]:], true
			}
		}
		if !cmdSwitchWord.MatchString(word) {
			return "", false
		}
		rest = trimmed[end:]
	}
}

// Bounds of one cmd body reading. A command that needs more is judged as a
// state write when it names DefenseClaw state (over-block, never
// under-block), so a crafted command cannot outlast the hook budget
// (checker it10 RV10-3).
const (
	cmdMaxBodies    = 64
	cmdMaxArgSpans  = 64
	cmdMaxNestDepth = 6
)

type cmdBodyReader struct {
	readings []cmdOuterReading
	bodies   []string
	seen     map[string]bool
	budget   int
	overflow bool
}

func (r *cmdBodyReader) add(body string) {
	body = strings.TrimSpace(body)
	if body == "" || r.seen[body] {
		return
	}
	if len(r.bodies) >= cmdMaxBodies {
		r.overflow = true
		return
	}
	r.seen[body] = true
	r.bodies = append(r.bodies, body)
}

func (r *cmdBodyReader) read(command string, depth int) {
	cost := len(command) * len(r.readings)
	if r.overflow || depth > cmdMaxNestDepth || cost > r.budget {
		r.overflow = true
		return
	}
	r.budget -= cost
	for _, reading := range r.readings {
		r.readWith(command, reading, depth)
	}
}

// readArgvHeredocs reads the here-document bodies of the Git Bash
// substitution body sub, whose output a launcher or a shell runs
// (cmdTextSpan.argvRuns): as a shell's and as cmd's (GAP-2539).
func (r *cmdBodyReader) readArgvHeredocs(sub string, depth int) {
	spans, _ := cmdTextSpans(sub, cmdReadingGitBash)
	for _, span := range spans {
		if span.heredoc && !r.overflow {
			r.add(span.inner)
			r.read(span.inner, depth+1)
		}
	}
}

func (r *cmdBodyReader) readWith(command string, reading cmdOuterReading, depth int) {
	spans, stops := cmdTextSpans(command, reading)
	if stops {
		return // PowerShell runs nothing of a command it cannot parse.
	}
	for _, span := range spans {
		if r.overflow {
			return
		}
		if span.cmdFeed {
			r.add(span.inner) // cmd <<EOF: cmd.exe runs the body lines.
		}
		if span.runs {
			if span.args {
				// Start-Process powershell -ArgumentList '-c "..."': the
				// string is the argument list of a PowerShell.
				r.read("powershell "+span.inner, depth+1)
			} else {
				r.read(span.inner, depth+1)
			}
		}
		if reading != cmdReadingCMD && span.expands {
			subs := span.subs
			if !span.hasSubs {
				subs = cmdSubexpressions(span.inner, reading)
			}
			for _, sub := range subs {
				r.read(sub, depth+1)
				if span.argvRuns {
					r.readArgvHeredocs(sub, depth+1)
				}
			}
		}
	}
	var argSpans []int
	for k, span := range spans {
		if span.args {
			argSpans = append(argSpans, k)
		}
	}
	breaks := cmdStatementBreaks(command, spans)
	ends := cmdBodyEnds(command, spans, reading)
	for _, loc := range cmdProgramWord.FindAllStringIndex(command, -1) {
		if r.overflow {
			return
		}
		start := loc[0]
		if strings.ContainsRune(" \t\r\n;|&(){}", rune(command[start])) {
			start++
		}
		if span, in := cmdSpanAt(spans, start); in && (span.start != start || span.end != loc[1]) {
			continue // Text the outer shell does not run (a quoted program path is run).
		}
		rest := command[loc[1]:]
		if rest != "" && !strings.ContainsRune(" \t\r\n/'\"", rune(rest[0])) {
			continue // cmdlet, cmdkey, ...: another program.
		}
		body, ok := cmdSwitchRunBody(rest)
		if !ok {
			r.addArgumentList(command, spans, argSpans, breaks, start, loc[1], rest)
			continue
		}
		bodyStart := len(command) - len(body)
		if k, _ := slices.BinarySearch(ends, bodyStart); k < len(ends) {
			body = command[bodyStart:ends[k]]
		}
		r.add(body)
		trimmed := strings.TrimSpace(body)
		if trimmed == "" {
			continue
		}
		quote := trimmed[0]
		if quote != '\'' && quote != '"' {
			continue
		}
		if end := strings.IndexByte(trimmed[1:], quote); end >= 0 {
			// The outer shell's quoted word.
			r.add(trimmed[1 : end+1])
		}
		if last := strings.LastIndexByte(trimmed, quote); last > 0 {
			// cmd /c strips the first and the last quote of the line.
			r.add(trimmed[1:last] + trimmed[last+1:])
		}
	}
}

// addArgumentList reads Start-Process cmd -ArgumentList '/c ...': the
// argument string (an array is joined with spaces, as PowerShell does) of the
// same statement, after or before the program word, or the positional
// argument right after Start-Process cmd, is the cmd command line.
func (r *cmdBodyReader) addArgumentList(command string, spans []cmdTextSpan, argSpans, breaks []int, start, wordEnd int, rest string) {
	statementEnd := len(command)
	if k, _ := slices.BinarySearch(breaks, wordEnd); k < len(breaks) {
		statementEnd = breaks[k]
	}
	statementStart := 0
	if k, _ := slices.BinarySearch(breaks, start); k > 0 {
		statementStart = breaks[k-1] + 1
	}
	collect := func(from, to int) []string {
		var args []string
		k, _ := slices.BinarySearchFunc(argSpans, from, func(index, pos int) int {
			if spans[index].start < pos {
				return -1
			}
			return 1
		})
		for ; k < len(argSpans) && spans[argSpans[k]].start < to; k++ {
			if len(args) >= cmdMaxArgSpans {
				r.overflow = true
				return nil
			}
			args = append(args, spans[argSpans[k]].inner)
		}
		return args
	}
	args := collect(wordEnd, statementEnd)
	if len(args) == 0 {
		// -ArgumentList before the program word (-FilePath last).
		args = collect(statementStart, start)
	}
	if len(args) == 0 && cmdStartProcessWord.MatchString(command[max(0, start-64):start]) {
		// Start-Process cmd '/c ...': the positional argument list.
		after := wordEnd + len(rest) - len(strings.TrimLeft(rest, " \t"))
		if k := cmdFirstSpanFrom(spans, after); k < len(spans) && spans[k].start == after {
			args = append(args, spans[k].inner)
		}
	}
	if len(args) == 0 || r.overflow {
		return
	}
	if argBody, ok := cmdSwitchRunBody(strings.Join(args, " ")); ok {
		r.add(argBody)
	}
}

// cmdInvocationReadings returns the command lines a shell command hands to
// cmd.exe through cmd /c or cmd /k, read after the outer shell's own quote
// removal: a single-quoted (PowerShell, Git Bash) body is its text, a
// double-quoted one loses its first and last quote as cmd /c does, and a
// Start-Process -ArgumentList string is the cmd command line. The program
// word counts only where some reading of the outer shell (PowerShell, Git
// Bash, and cmd itself for a CMD tool call) runs it: in command position, not
// inside a quoted word, a comment or a here-string that every reading reads
// as text (RV9-1), except a string that is itself run (powershell, pwsh,
// Invoke-Expression, bash -c, $(...) or a Git Bash `...` inside double
// quotes), which is read again. complete is false when the command needs
// more reading than the bounds allow.
func cmdInvocationReadings(command string, includeCMD bool) (bodies []string, complete bool) {
	if !cmdSpellingPossible(command) {
		// No reading can run cmd.exe: the bounds below must not turn a
		// large or deeply nested command into a write (rows17 B08).
		return nil, true
	}
	r := &cmdBodyReader{
		readings: []cmdOuterReading{cmdReadingPowerShell, cmdReadingGitBash},
		seen:     map[string]bool{},
		budget:   8*len(command) + 1<<16,
	}
	if includeCMD {
		r.readings = append(r.readings, cmdReadingCMD)
	}
	r.read(command, 0)
	return r.bodies, !r.overflow
}

// cmdSpellingPossible reports whether some reading of command may name
// cmd.exe: "cmd" or "comspec" in the text with every quote, escape and
// continuation character (quotes, backtick, caret, backslash, CR, LF) and
// every non-ASCII rune taken out. It only ever over-reports, so a command it
// rejects has no cmd program word in any reading.
func cmdSpellingPossible(command string) bool {
	var b strings.Builder
	b.Grow(len(command))
	for _, r := range command {
		switch {
		case r >= utf8.RuneSelf, r == 0x22, r == 0x27, r == 0x60, r == 0x5e, r == 0x5c, r == 0x0d, r == 0x0a:
			continue
		case r >= 0x41 && r <= 0x5a:
			b.WriteRune(r + 0x20)
		default:
			b.WriteRune(r)
		}
	}
	folded := b.String()
	return strings.Contains(folded, "cmd") || strings.Contains(folded, "comspec")
}

// provenCMDSlashCStateWrite judges the body of a cmd /c or cmd /k call as
// the cmd command it is (GAP-2408). Without /d the parser keeps cmd /c opaque,
// because a Command Processor AutoRun entry may run first; AutoRun cannot stop
// the body from running, so a body that writes, empties, moves or deletes
// DefenseClaw state (cmd /c "type nul > %USERPROFILE%\.defenseclaw\config.yaml",
// & cmd /c, cmd //c from Git Bash, cmd /v:on /c, cmd /k, $env:ComSpec /c,
// Start-Process cmd -ArgumentList '/c ...') still does. Only the state-write
// proof reads the twin. The caller has already seen a DefenseClaw state
// mention, so a command too large to read within the bounds counts as the
// write (RV10-3).
func provenCMDSlashCStateWrite(request trustedActionRequest) bool {
	home := request.Input.ActiveHome
	windowsHome := len(home) >= 2 && home[1] == ':'
	switch request.Input.DialectHint {
	case actionfacts.DialectCMD, actionfacts.DialectPowerShell:
	case "", actionfacts.DialectPOSIX:
		// No grammar or the Git Bash one: only a Windows home has cmd.
		if !windowsHome {
			return false
		}
	default:
		return false
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return false
	}
	includeCMD := request.Input.DialectHint == actionfacts.DialectCMD
	// The bounds count distinct bodies: a body two readings or two depths
	// yield is judged once (RV11-2).
	const maxReadings, maxReadBytes = 128, 1 << 20
	pending, readings, readBytes := []string{command}, 0, 0
	seen := map[string]bool{}
	for depth := 0; depth < 3 && len(pending) > 0; depth++ {
		var next []string
		for _, outer := range pending {
			bodies, complete := cmdInvocationReadings(outer, includeCMD)
			if !complete {
				return true
			}
			for _, body := range bodies {
				if seen[body] {
					continue
				}
				seen[body] = true
				readings++
				readBytes += len(body)
				if readings > maxReadings || readBytes > maxReadBytes {
					return true
				}
				input := request.Input
				input.Command, input.Args, input.Argv = body, nil, nil
				input.DialectHint = actionfacts.DialectCMD
				twin := request
				twin.Input = input
				if v2ProvenCMDStateMutationPath(actionfacts.Analyze(input), twin) {
					return true
				}
				next = append(next, body)
			}
		}
		pending = next
	}
	return false
}

// v2ApplyWindowsCMDStateWriteParity runs the bounded Windows cmd /c, cmd /k,
// %ComSpec%, $env:ComSpec, Start-Process, and heredoc cmd state-write reader
// (GAP-2408 / R105) when a command mentions .defenseclaw and may name cmd.exe.
func v2ApplyWindowsCMDStateWriteParity(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if v2ParityHasRule(findings, "tamper.detector_state_write") {
		return findings
	}
	if !v2WindowsCMDStateWriteMatches(request) {
		return findings
	}
	return v2WithProvenActiveStateMutation(request, findings)
}

func v2WindowsCMDStateWriteMatches(request trustedActionRequest) bool {
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return false
	}
	low := workcount.LowerText(command)
	isArchiveHome := v2CommandHasArchiveExtractor(command) && (strings.Contains(low, "%userprofile%") || strings.Contains(low, "$home") || strings.Contains(low, "~/") || v2HasDriveBackslash(command) || v2HasMSYSDriveMount(command))
	if !strings.Contains(low, ".defenseclaw") && !isArchiveHome {
		return false
	}
	return provenCMDSlashCStateWrite(request)
}

func v2ProvenCMDStateMutationPath(facts actionfacts.Facts, request trustedActionRequest) bool {
	projected := facts.EnforcementProjection()
	if projected.ActiveHome == "" {
		return false
	}
	wholeActionProven := projected.Authoritative() && projected.EnforcementEligible()
	lineStaysOff := findStripLineStaysOffOf(request, path.Join(path.Clean(projected.ActiveHome), ".defenseclaw"))
	for _, candidate := range projected.Paths {
		command, ok := integrityCommandByID(projected, candidate.CommandID)
		if !ok {
			continue
		}
		provenMutation := wholeActionProven && stateCommandMutatesPath(command, candidate)
		if !provenMutation {
			provenMutation = provenPartialStateRedirect(facts, command, candidate)
		}
		if !provenMutation {
			provenMutation = provenPartialFindHandOff(facts, command, candidate)
		}
		if !provenMutation {
			continue
		}
		if raw, ok := v2CMDDotDotWalkSpelling(candidate, request); ok {
			physicalCandidate := candidate
			physicalCandidate.Resolved = raw
			if provenStateCandidateMatches(projected, command, physicalCandidate, request, lineStaysOff) {
				return true
			}
		}
		if provenStateCandidateMatches(projected, command, candidate, request, lineStaysOff) {
			return true
		}
	}
	return !wholeActionProven && placedStatementStateWrite(facts, request)
}

func v2CMDDotDotWalkSpelling(candidate actionfacts.PathFact, request trustedActionRequest) (string, bool) {
	cwd := request.Input.CWD
	if !filepath.IsAbs(cwd) && filepath.IsAbs(request.evidenceCWD) {
		cwd = request.evidenceCWD
	}
	if !filepath.IsAbs(cwd) {
		if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			cwd = filepath.Clean(c)
		}
	}
	raw, ok := hookpaths.RawDotDotOperandForFact(candidate, cwd)
	if !ok {
		return "", false
	}
	if raw == candidate.Value && filepath.IsAbs(raw) {
		return raw, true
	}
	if candidate.Resolved == "" || !sameCleanPath(raw, candidate.Resolved) {
		return "", false
	}
	return raw, true
}
