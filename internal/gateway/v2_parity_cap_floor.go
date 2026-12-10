// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// The cap floor: the one place a shell call that hit a reading cap keeps the
const (
	// capFloorMaxTwins bounds the pieces judged for one hook call, nested
	capFloorMaxTwins = 16
	// capFloorMaxDepth bounds how many times a body twin that hits a cap is
	capFloorMaxDepth = 2
	// capFloorPieceBytes bounds a statement judged on its own: the padding
	capFloorPieceBytes = 4 << 10
	// capFloorBodyBytes bounds a shell body judged on its own: a larger body
	capFloorBodyBytes = 256 << 10
	// capFloorHeadScan and capFloorTailScan bound the bytes cut into pieces:
	capFloorHeadScan = 64 << 10
	capFloorTailScan = 32 << 10
	// capFloorConsumerBytes bounds the statement-prefix bytes one call's cut
	capFloorConsumerBytes = 256 << 10
)

// capFloorState is the shared state of one hook call's cap floor.
type capFloorState struct {
	twins int // pieces judged so far, for capFloorMaxTwins
	// stopped holds the caps the floor itself stopped at, in the call or in
	stopped bounded.CapSet
}

// withCapFloor adds to the findings of the call in request the blocks its cap
type v2CapFloorStateKey struct{}

func v2CapFloorStateFrom(ctx context.Context) *capFloorState {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(v2CapFloorStateKey{}).(*capFloorState)
	return s
}

func withV2CapFloorState(ctx context.Context, s *capFloorState) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, v2CapFloorStateKey{}, s)
}

func withCapFloor(parent context.Context, request trustedActionRequest, findings []RuleFinding, analyzed bounded.CapSet, statementsOnly bool) []RuleFinding {
	state := v2CapFloorStateFrom(parent)
	if state == nil {
		return findings
	}
	findings = capFloorJudge(parent, request, findings, analyzed, statementsOnly)
	if request.capFloorDepth == 0 && state.stopped.Any() {
		// A limit of the floor itself, or of a piece, is the call's: at
		findings = withBoundedTruncation(findings, state.stopped, request)
	}
	return findings
}

// capFloorJudge is withCapFloor for one call or piece twin: it judges the
func capFloorJudge(parent context.Context, request trustedActionRequest, findings []RuleFinding, analyzed bounded.CapSet, statementsOnly bool) []RuleFinding {
	state := v2CapFloorStateFrom(parent)
	owner := request.capFloorDepth == 0
	if analyzed.Any() {
		// The analysis bound is a bound-rule cap for every call, whatever
		if owner {
			findings = withBoundedTruncation(findings, analyzed, request)
		} else {
			state.stopped = state.stopped.Union(analyzed)
		}
	}
	command, known := trustedBashCommandInput(request.Input)
	if !trustedBashExecutionTool(request.Input.Tool) ||
		request.Input.DialectHint != "" && request.Input.DialectHint != actionfacts.DialectPOSIX ||
		!known || command == "" || v2LooksNativePowerShellCommand(command) {
		return findings
	}
	capped := boundedLimitIndex(findings) >= 0 || analyzed.Any()
	if !capped && !strings.Contains(command, "<<") || !analyzed.Any() && !capFloorMayNameProtected(request) {
		// A call whose text names no protected target or state has no
		return findings
	}
	if capped && len(command) > capFloorPieceBytes {
		prefix := command[:min(len(command), capFloorPieceBytes)]
		if strings.Contains(prefix, "<<") {
			if hdr := v2HeredocHeaderCommand(prefix); hdr != "" && hdr != strings.TrimSpace(command) && hookpaths.BoundCallMayNameProtected(hdr, request.Input.CWD, request.Input.ActiveHome) {
				state.twins++
				findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, capFloorTwin(request, hdr))))
			}
		}
	}
	head, tail, unread := capFloorPieces(command, request.Input.ActiveHome)
	if unread {
		state.stopped = state.stopped.Union(bounded.Of(bounded.Bytes))
	}
	if request.capFloorDepth > capFloorMaxDepth {
		// A piece nested past the bound is judged as it is but never cut
		if capped || capFloorHasBody(head) || capFloorHasBody(tail) {
			state.stopped = state.stopped.Union(bounded.Of(bounded.Depth))
		}
		return findings
	}
	if tail != nil {
		state.stopped = state.stopped.Union(bounded.Of(bounded.Bytes))
	}
	if statementsOnly {
		head, tail = slices.DeleteFunc(head, capFloorPiece.isBody), slices.DeleteFunc(tail, capFloorPiece.isBody)
	}
	if !capped {
		if strings.Contains(command, "nsenter") ||
			(strings.Contains(command, "chroot") && (v2OrdinaryChrootBodyWrites(request) || v2CommandHasUnresolvedChrootBody(request, command))) {
			return findings
		}
		// No cap: only a here-document fed to a shell is judged as the
		notFed := func(p capFloorPiece) bool { return !p.fedBody }
		head, tail = slices.DeleteFunc(head, notFed), slices.DeleteFunc(tail, notFed)
	}
	cwd, home := request.Input.CWD, request.Input.ActiveHome
	whole := strings.TrimSpace(command)
	// The project walk of the path screen is the per-user reading: a
	walk := !request.ProtectedHomeHook
	picked, more := capFloorPick(head, tail, command, cwd, home, analyzed.Any(), walk, capFloorMaxTwins-state.twins)
	if more {
		state.stopped = state.stopped.Union(bounded.Of(bounded.Items))
	}
	for _, piece := range picked {
		text := piece.text(command)
		if text == "" {
			continue
		}
		if text == whole {
			if len(text) > capFloorPieceBytes && !piece.isBody() && strings.Contains(text, "<<") {
				state.stopped = state.stopped.Union(bounded.Of(bounded.Bytes))
				if hdr := v2HeredocHeaderCommand(text); hdr != "" && len(hdr) <= capFloorPieceBytes && hdr != whole {
					state.twins++
					findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, capFloorTwin(request, hdr))))
				}
			}
			continue
		}
		if len(text) > capFloorPieceBytes && !piece.isBody() || len(text) > capFloorBodyBytes {
			state.stopped = state.stopped.Union(bounded.Of(bounded.Bytes))
			if !piece.isBody() && strings.Contains(text, "<<") {
				if hdr := v2HeredocHeaderCommand(text); hdr != "" && len(hdr) <= capFloorPieceBytes {
					state.twins++
					findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, capFloorTwin(request, hdr))))
				}
			}
			continue
		}
		state.twins++
		findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, capFloorTwin(request, text))))
	}
	return findings
}

// capFloorHasBody reports a shell script among the pieces: a body of a shell
func capFloorHasBody(pieces []capFloorPiece) bool {
	return slices.ContainsFunc(pieces, capFloorPiece.isBody)
}

// capFloorTwin is request with text as its whole command, judged by every
func capFloorTwin(request trustedActionRequest, text string) trustedActionRequest {
	twin := request
	twin.Input.Command, twin.Input.Args, twin.Input.Argv = text, nil, nil
	twin.LegacyText = text
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	twin.capFloorSeen = false
	twin.capFloorDepth = request.capFloorDepth + 1
	if _, ok := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]; ok {
		// The hook client's reason is its reading of the whole call (the
		twin.ResolvedWriteTargets = maps.Clone(request.ResolvedWriteTargets)
		delete(twin.ResolvedWriteTargets, hookpaths.UnprovenReasonKey)
	}
	if command, ok := trustedBashCommandInput(request.Input); ok &&
		clientCarryIsUnknownMention(request, request.ResolvedWriteTargets, command, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint) {
		// The client's protected decision is its reading of the whole call
		twin.ResolvedWriteTargets = maps.Clone(twin.ResolvedWriteTargets)
		delete(twin.ResolvedWriteTargets, hookpaths.ActionDecisionKey)
	}
	return twin
}

// capFloorProven keeps the findings of a piece twin that a reader proved: an
func capFloorProven(found []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(found, func(f RuleFinding) bool {
		id := canonicalTrustedRuleID(f.RuleID)
		return !f.contributesToEnforcement() || !f.proof.authorizes(f.RuleID) ||
			f.proof.kind == findingProofEvaluationFailure ||
			f.Title == unreadWriteTargetTitle ||
			f.Title == "Effect-model protected-target unknown verdict" ||
			id == evaluationLimitRuleID || id == canonicalTrustedRuleID(parseFailureRuleID)
	})
}

// capFloorPiece is one statement (a byte range of the command) or one static
type capFloorPiece struct {
	start, end int
	// body is the value of a shell body (see capFloorSingleQuoted); "" for
	body string
	// fedBody marks a here-document body fed to a shell.
	fedBody bool
}

func (p capFloorPiece) isBody() bool { return p.body != "" }

func (p capFloorPiece) text(command string) string {
	if p.body != "" {
		return strings.TrimSpace(p.body)
	}
	return capFloorStripKeywords(strings.TrimSpace(command[p.start:p.end]))
}

// capFloorPick returns at most limit pieces that may name a protected target
func capFloorPick(head, tail []capFloorPiece, command, cwd, home string, anyPath, walk bool, limit int) (picked []capFloorPiece, more bool) {
	front := newCapFloorRegion(head, command, cwd, home, anyPath, walk)
	back := front
	if tail != nil {
		back = newCapFloorRegion(tail, command, cwd, home, anyPath, walk)
		back.paths = front.paths
	}
	if limit > 0 {
		front.find(0, len(head), true, (limit+1)/2)
		back.find(0, len(back.pieces), false, limit-len(front.picked)+len(back.picked))
		picked = front.chosen()
		if tail != nil {
			picked = append(picked, back.chosen()...)
		}
	}
	// One more search each way: a piece naming a target past the limit.
	if len(picked) >= limit {
		n := len(front.picked)
		front.find(0, len(head), true, n+1)
		more = len(front.picked) > n
		if tail != nil && !more {
			n = len(back.picked)
			back.find(0, len(back.pieces), false, n+1)
			more = len(back.picked) > n
		}
	}
	return picked, more
}

// capFloorRegion is the halving search over the pieces of one cut region.
type capFloorRegion struct {
	pieces    []capFloorPiece
	command   string
	cwd, home string
	anyPath   bool
	// walk: the project paths of a piece are read on the disk
	walk   bool
	paths  map[string]capFloorPathKind
	reach  []int
	picked map[int]bool
	// named holds the answer of names for each range read: the search from
	named map[[2]int]bool
}

func newCapFloorRegion(pieces []capFloorPiece, command, cwd, home string, anyPath, walk bool) *capFloorRegion {
	// Pieces are in the order of their start; a body lies inside the
	reach := make([]int, len(pieces))
	for i, piece := range pieces {
		reach[i] = piece.end
		if i > 0 && reach[i-1] > reach[i] {
			reach[i] = reach[i-1]
		}
	}
	return &capFloorRegion{pieces: pieces, command: command, cwd: cwd, home: home, anyPath: anyPath, walk: walk,
		paths: map[string]capFloorPathKind{}, reach: reach, picked: map[int]bool{}, named: map[[2]int]bool{}}
}

func (r *capFloorRegion) names(lo, hi int) bool {
	key := [2]int{lo, hi}
	if named, ok := r.named[key]; ok {
		return named
	}
	named := r.rangeNames(lo, hi)
	r.named[key] = named
	return named
}

func (r *capFloorRegion) rangeNames(lo, hi int) bool {
	text := ""
	if hi-lo == 1 {
		text = r.pieces[lo].text(r.command)
	} else {
		text = r.command[r.pieces[lo].start:max(r.reach[hi-1], r.pieces[lo].start)]
	}
	if text == "" {
		return false
	}
	// The path screen first: it reads the text once and the project folders
	if r.anyPath && capFloorMayNamePath(text) && r.mayLeave(text) {
		return true
	}
	return hookpaths.BoundCallMayNameProtected(text, r.cwd, r.home)
}

// mayLeave reports a text with a word that may name something outside the
func (r *capFloorRegion) mayLeave(text string) bool {
	if !r.walk || runtime.GOOS == "windows" || !filepath.IsAbs(r.cwd) ||
		strings.ContainsAny(text, "~$%\\`*?[{:'\"") || strings.Contains(text, "..") {
		return true
	}
	for _, word := range strings.FieldsFunc(text, capFloorWordSeparator) {
		if !strings.Contains(word, "/") {
			continue
		}
		// A first segment that is not a plain name (@/x, +/x, ,/x) is not
		if word[0] == '/' || word[0] == '-' || !capFloorPlainNameStart(word[0]) || r.linkOnWay(word) {
			return true
		}
	}
	return false
}

func capFloorWordSeparator(c rune) bool {
	return unicode.IsSpace(c) || strings.ContainsRune(";|&()<>=,", c)
}

// capFloorPathKind is what a project path is on the disk, for mayLeave.
type capFloorPathKind uint8

const (
	capFloorPathFolder capFloorPathKind = iota // a folder: read on
	capFloorPathEnd                            // missing or a plain file: nothing past it
	capFloorPathLeaves                         // a link, a special file, or unreadable
)

// linkOnWay reports a project path (relative to the working directory) with
func (r *capFloorRegion) linkOnWay(word string) bool {
	path := r.cwd
	for _, part := range strings.Split(word, "/") {
		if part == "" || part == "." {
			continue
		}
		path = filepath.Join(path, part)
		kind, seen := r.paths[path]
		if !seen {
			kind = capFloorPathKindOf(path)
			r.paths[path] = kind
		}
		switch kind {
		case capFloorPathLeaves:
			return true
		case capFloorPathEnd:
			return false
		}
	}
	return false
}

func capFloorPathKindOf(path string) capFloorPathKind {
	info, err := hookpaths.Lstat(path)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist):
		return capFloorPathEnd
	case err != nil || info.Mode()&os.ModeSymlink != 0:
		return capFloorPathLeaves
	case info.IsDir():
		return capFloorPathFolder
	case info.Mode().IsRegular():
		return capFloorPathEnd
	}
	return capFloorPathLeaves
}

// capFloorMayNamePath reports a text that may name a path or a value built at
func capFloorMayNamePath(text string) bool {
	return strings.ContainsAny(text, "/~$%\\")
}

// find picks, in order (forward from the start, else from the end), the
func (r *capFloorRegion) find(lo, hi int, forward bool, want int) {
	if lo >= hi || len(r.picked) >= want || !r.names(lo, hi) {
		return
	}
	if hi-lo == 1 {
		r.picked[lo] = true
		return
	}
	mid := (lo + hi) / 2
	if forward {
		r.find(lo, mid, forward, want)
		r.find(mid, hi, forward, want)
	} else {
		r.find(mid, hi, forward, want)
		r.find(lo, mid, forward, want)
	}
}

func (r *capFloorRegion) chosen() []capFloorPiece {
	var out []capFloorPiece
	for i, piece := range r.pieces {
		if r.picked[i] {
			out = append(out, piece)
		}
	}
	return out
}

// capFloorPieces cuts command into pieces (see capFloorPiece): head is the
func capFloorPieces(command, home string) (head, tail []capFloorPiece, unread bool) {
	reader := &capFloorConsumerReader{home: home, budget: capFloorConsumerBytes}
	if len(command) <= capFloorHeadScan+capFloorTailScan {
		return capFloorCut(command, reader, 0, len(command)), nil, reader.unread
	}
	headEnd := capFloorHeadScan
	if i := strings.LastIndexAny(command[:headEnd], ";\n"); i > 0 {
		headEnd = i
	}
	tailStart := len(command) - capFloorTailScan
	if i := strings.IndexAny(command[tailStart:], ";\n"); i >= 0 {
		tailStart += i + 1
	}
	return capFloorCut(command, reader, 0, headEnd), capFloorCut(command, reader, tailStart, len(command)), reader.unread
}

// capFloorConsumerReader reads the consumers of one call's statements
type capFloorConsumerReader struct {
	home   string
	budget int
	unread bool // a read was refused at the budget
	// last is the latest reading: the prefix command[stmt:end] and what
	last struct {
		valid     bool
		stmt, end int
		program   string
		args      []string
		known     bool
	}
}

// read is capFloorConsumer of command[stmt:i], charged to the budget. ok is
func (r *capFloorConsumerReader) read(command string, stmt, i int) (program string, args []string, known, ok bool) {
	if i-stmt > r.budget {
		r.unread = true
		return "", nil, false, false
	}
	r.budget -= i - stmt
	program, args, known = capFloorConsumer(command[stmt:i], r.home)
	r.last.valid, r.last.stmt, r.last.end = true, stmt, i
	r.last.program, r.last.args, r.last.known = program, args, known
	return program, args, known, true
}

// shellDashC is capFloorDashC of the reading of command[stmt:i]. grows
func (r *capFloorConsumerReader) shellDashC(command string, stmt, i int, grows bool) (dashC, ok bool) {
	if l := r.last; grows && l.valid && l.stmt == stmt && l.end <= i && l.known && len(l.args) > 0 &&
		(!slices.Contains(capFloorShells, l.program) || capFloorNeverDashC(l.args[len(l.args)-1])) {
		return false, true
	}
	program, args, known, ok := r.read(command, stmt, i)
	return ok && capFloorDashC(program, args, known), ok
}

// shellStdin is capFloorStdin of the reading of command[stmt:i]; ok is false past the
func (r *capFloorConsumerReader) shellStdin(command string, stmt, i int) (stdin, ok bool) {
	program, args, known, ok := r.read(command, stmt, i)
	return ok && capFloorStdin(program, args, known), ok
}

// capFloorPlainNameStart reports a byte that starts a plain file name: a
func capFloorPlainNameStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.'
}

// capFloorNeverDashC reports a static word that no text appended to it makes a
func capFloorNeverDashC(word string) bool {
	return word != "" && (!strings.HasPrefix(word, "-") || strings.HasPrefix(word, "--") || strings.ContainsAny(word, "=/"))
}

// capFloorPlainByte reports an unquoted byte that is itself in the value of
func capFloorPlainByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("_./-,:@%+=", c) >= 0
}

// capFloorHeredoc is a here-document whose body starts after the next line
type capFloorHeredoc struct {
	delimiter string
	stripTabs bool
	fed       bool // the statement feeds it to a shell as its script
}

// capFloorCut cuts command[from:to] into statements and shell bodies, reading
func capFloorCut(command string, reader *capFloorConsumerReader, from, to int) []capFloorPiece {
	var pieces []capFloorPiece
	// broken is set by an unquoted blank or redirect since the last
	broken := false
	// wordFrom is the offset where the word in progress starts (after the
	wordFrom := from
	// plain is cleared by any part of the word in progress that is not a
	plain := true
	var pending []capFloorHeredoc
	// open holds the open double quotes (") and subshells or command
	var open []byte
	start := from
	// stmt is the start of the statement in progress at the current nesting:
	stmt := from
	var stmtOpen []int
	// pipeFrom is the start of the pipeline in progress (-1 for none): a
	pipeFrom := -1
	cut := func(end, next int) {
		if pipeFrom >= 0 && end > pipeFrom {
			pieces = append(pieces, capFloorPiece{start: pipeFrom, end: end})
		}
		pipeFrom = -1
		if end > start {
			pieces = append(pieces, capFloorPiece{start: start, end: end})
		}
		start, stmt = next, next
		plain, wordFrom = true, next
	}
	cutPipe := func(end, next int) {
		if pipeFrom < 0 {
			pipeFrom = start
		}
		if end > start {
			pieces = append(pieces, capFloorPiece{start: start, end: end})
		}
		start, stmt = next, next
		plain, wordFrom = true, next
	}
	// enter opens a $( or ( at i whose statement starts at next.
	enter := func(i, next int) {
		stmtOpen = append(stmtOpen, stmt)
		cut(i, next)
		open = append(open, '(')
	}
	wordStart := func(i int) bool {
		j := i - 1
		for j > from && command[j] == '\n' && command[j-1] == '\\' && !capFloorEscaped(command, from, j-1) {
			// A line continuation is removed before the word is read.
			j -= 2
		}
		return j < from || strings.IndexByte(" \t\n;&|()`", command[j]) >= 0 && !capFloorEscaped(command, from, j)
	}
	wordEnd := func(i int) bool { return i+1 >= to || strings.IndexByte(" \t\n;&|)`", command[i+1]) >= 0 }
	for i := from; i < to; {
		c := command[i]
		if n := len(open); n > 0 && open[n-1] == '"' {
			if c == '\\' || c == '$' || c == '`' {
				// An escape or an expansion inside the double quotes.
				plain = false
			}
			switch {
			case c == '\\':
				i += 2
			case c == '"':
				open = open[:n-1]
				i++
			case c == '$' && i+1 < to && command[i+1] == '(':
				enter(i, i+2)
				i += 2
			case c == '`':
				cut(i, i+1)
				i++
			default:
				i++
			}
			continue
		}
		switch {
		case c == ' ' || c == '\t' || c == '<' || c == '>':
			broken, plain, wordFrom = true, true, i+1
		case c == ')':
			broken = true
		case c != '\'' && c != '"' && !capFloorPlainByte(c):
			plain = false
		}
		switch {
		case c == '\\':
			i += 2
			continue
		case c == '\'':
			body, end := capFloorSingleQuoted(command, i, to)
			if end < 0 {
				// An unclosed quote: the rest is one word.
				i = to
				continue
			}
			// Past the reader's budget the quoted word is not judged as a
			if dashC, _ := reader.shellDashC(command, stmt, i, !broken && plain && reader.last.end > wordFrom); dashC {
				pieces = append(pieces, capFloorPiece{start: i, end: end, body: body})
			}
			// The helper also folds escaped quote joins. Those are not
			plain = plain && len(body) == end-i-2
			broken = false
			i = end
			continue
		case c == '"':
			open = append(open, '"')
			i++
			continue
		case c == '#' && wordStart(i):
			cut(i, i)
			end := strings.IndexByte(command[i:to], '\n')
			if end < 0 {
				i, start = to, to
				continue
			}
			i, start = i+end, i+end
			continue
		case c == '<' && strings.HasPrefix(command[i:to], "<<<"):
			// A here-string: a word, not a here-document.
			i += 3
			continue
		case c == '<' && strings.HasPrefix(command[i:to], "<<"):
			doc, end, ok := capFloorHeredocAt(command, i, to)
			if ok {
				// Past the reader's budget the body is not judged as a
				doc.fed, _ = reader.shellStdin(command, stmt, i)
				pending = append(pending, doc)
				i = end
				continue
			}
			i += 2
			continue
		case c == '\n':
			cut(i, i+1)
			i++
			for _, doc := range pending {
				bodyStart := i
				lineEnd := i
				for i < to {
					lineEnd = strings.IndexByte(command[i:to], '\n')
					if lineEnd < 0 {
						lineEnd = to
					} else {
						lineEnd += i
					}
					line := command[i:lineEnd]
					if doc.stripTabs {
						line = strings.TrimLeft(line, "\t")
					}
					if line == doc.delimiter {
						break
					}
					i = min(lineEnd+1, to)
				}
				if doc.fed && i > bodyStart {
					pieces = append(pieces, capFloorPiece{start: bodyStart, end: i, body: command[bodyStart:i], fedBody: true})
				}
				i = min(lineEnd+1, to)
			}
			pending = nil
			start, stmt = i, i
			continue
		case c == ';' || c == '`':
			cut(i, i+1)
		case c == '(' || c == '$' && i+1 < to && command[i+1] == '(':
			next := i + 1
			if c == '$' {
				next++
			}
			enter(i, next)
			i = next
			continue
		case c == ')':
			cut(i, i+1)
			if n := len(open); n > 0 && open[n-1] == '(' {
				open = open[:n-1]
				stmt = stmtOpen[len(stmtOpen)-1]
				stmtOpen = stmtOpen[:len(stmtOpen)-1]
			}
			// What follows the ) in the word around it holds the
			plain = false
		case c == '|' || c == '&':
			if i > from && (command[i-1] == '>' || command[i-1] == '<') || i+1 < to && command[i+1] == '>' {
				// A redirect (2>&1, &>, >|), not a list operator.
				break
			}
			next := i + 1
			if next < to && command[next] == c {
				next++
			}
			if c == '|' && next == i+1 {
				cutPipe(i, next)
			} else {
				cut(i, next)
			}
			i = next
			continue
		case (c == '{' || c == '}') && wordStart(i) && wordEnd(i):
			cut(i, i+1)
		}
		i++
	}
	cut(to, to)
	// A body piece is added when its quote or here-document is read, before
	slices.SortStableFunc(pieces, func(a, b capFloorPiece) int { return a.start - b.start })
	return pieces
}

// capFloorSingleQuoted reads the single-quoted word at command[i] and the
func capFloorSingleQuoted(command string, i, to int) (value string, end int) {
	var b strings.Builder
	for {
		close := strings.IndexByte(command[i+1:to], '\'')
		if close < 0 {
			return "", -1
		}
		close += i + 1
		b.WriteString(command[i+1 : close])
		end = close + 1
		if strings.HasPrefix(command[end:to], `\''`) {
			b.WriteByte('\'')
			i = end + 2
			continue
		}
		return b.String(), end
	}
}

// capFloorEscaped reports whether command[i] is escaped: an odd number of
func capFloorEscaped(command string, from, i int) bool {
	n := 0
	for j := i - 1; j >= from && command[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// capFloorHeredocAt reads the here-document operator at command[i] (<< or
func capFloorHeredocAt(command string, i, to int) (doc capFloorHeredoc, end int, ok bool) {
	j := i + 2
	if j < to && command[j] == '-' {
		doc.stripTabs = true
		j++
	}
	for j < to && (command[j] == ' ' || command[j] == '\t') {
		j++
	}
	var b strings.Builder
	for j < to && strings.IndexByte(" \t\r\n;|&()<>", command[j]) < 0 {
		switch c := command[j]; c {
		case '\'', '"':
			close := strings.IndexByte(command[j+1:to], c)
			if close < 0 {
				return capFloorHeredoc{}, 0, false
			}
			b.WriteString(command[j+1 : j+1+close])
			j += close + 2
		case '\\':
			if j+1 < to {
				b.WriteByte(command[j+1])
			}
			j += 2
		default:
			b.WriteByte(c)
			j++
		}
	}
	doc.delimiter = b.String()
	return doc, min(j, to), doc.delimiter != ""
}

// capFloorShells are the POSIX shell programs: a program that reads its
var capFloorShells = []string{"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash"}

// capFloorConsumer reads the program a statement prefix runs, the one that
func capFloorConsumer(prefix, home string) (program string, args []string, known bool) {
	return hookpaths.StatementProgram(capFloorStripKeywords(strings.TrimSpace(prefix)), home)
}

// capFloorDashCOption reports a shell option word that takes the script from
func capFloorDashCOption(word string) bool {
	return strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--") &&
		!strings.ContainsAny(word, "=/") && strings.Contains(word[1:], "c")
}

// capFloorDashC reports a consumer reading (capFloorConsumer) of a statement
func capFloorDashC(program string, args []string, known bool) bool {
	return known && slices.Contains(capFloorShells, program) && len(args) > 0 && capFloorDashCOption(args[len(args)-1])
}

// capFloorStdin reports a consumer reading (capFloorConsumer) of a statement
func capFloorStdin(program string, args []string, known bool) bool {
	if !known {
		return true
	}
	if !slices.Contains(capFloorShells, program) {
		return false
	}
	for _, word := range args {
		if word != "" && (!strings.HasPrefix(word, "-") || capFloorDashCOption(word)) {
			return false
		}
	}
	return true
}

// capFloorStripKeywords drops the reserved words that start a piece (then,
func capFloorStripKeywords(text string) string {
	for {
		word, rest, _ := strings.Cut(text, " ")
		switch word {
		case "if", "then", "else", "elif", "do", "while", "until", "!", "time", "fi", "done", "esac", "{", "}":
			text = strings.TrimSpace(rest)
			continue
		}
		return text
	}
}

// capFloorAnalysisCaps is the cap set of an action analysis of a shell call
func capFloorAnalysisCaps(input actionfacts.Input, facts actionfacts.Facts) bounded.CapSet {
	var set bounded.CapSet
	if !trustedBashExecutionTool(facts.Tool) {
		return set
	}
	if prefixWrapperChainPastBound(input, facts) {
		// A chain of plain prefix wrappers (sudo -n sudo -n ... rm) longer
		set = set.Union(bounded.Of(bounded.Depth))
	}
	if facts.Parse.Status != actionfacts.StatusLimitExceeded {
		return set
	}
	for _, issue := range facts.Parse.Issues {
		switch issue {
		case actionfacts.IssueDepthLimit, actionfacts.IssueWrapperLimit:
			set = set.Union(bounded.Of(bounded.Depth))
		case actionfacts.IssueNodeLimit:
			set = set.Union(bounded.Of(bounded.Nodes))
		case actionfacts.IssueFactLimit:
			set = set.Union(bounded.Of(bounded.Items))
		}
	}
	return set
}

// prefixWrapperChainPastBound reports a command of the facts whose chain of
func prefixWrapperChainPastBound(input actionfacts.Input, facts actionfacts.Facts) bool {
	var (
		alone actionfacts.WrapperFreeCalls
		read  bool
	)
	for _, command := range facts.Commands {
		if len(command.Argv) <= actionfacts.MaxWrapperDepth || command.Dialect != actionfacts.DialectPOSIX {
			continue
		}
		if handoff := actionfacts.InlineCodeHandoff(command.Argv); !handoff.Caps.Any() &&
			(handoff.From >= 0 || handoff.ProvenReads) {
			continue
		}
		static := make([]bool, len(command.Argv))
		for i := range static {
			static[i] = len(command.Arguments) != len(command.Argv) || !command.Arguments[i].Expands
		}
		run, wrapped := actionfacts.StaticPrefixWrapperChild(command.Argv, static)
		if !wrapped || run.Length <= actionfacts.MaxWrapperDepth {
			continue
		}
		if run.PastWrapperBound() || run.Index >= len(command.Argv) {
			return true
		}
		if !read {
			alone, read = actionfacts.NeutralWrapperFreeCalls(input, facts), true
		}
		if !alone.Runs(command.Argv[run.Index:], command.Redirects) {
			return true
		}
	}
	return false
}

// capFloorMayNameProtected reports a call whose command text may name a
func capFloorMayNameProtected(request trustedActionRequest) bool {
	command := request.Input.Command
	if command == "" {
		if field, present, valid := trustedTopLevelCommandField(request.Input.Args); valid && present {
			command = field
		}
	}
	if len(command) > capFloorHeadScan+capFloorTailScan {
		command = command[:capFloorHeadScan] + "\n" + command[len(command)-capFloorTailScan:]
	}
	return command != "" && hookpaths.BoundCallMayNameProtected(command, request.Input.CWD, request.Input.ActiveHome)
}
