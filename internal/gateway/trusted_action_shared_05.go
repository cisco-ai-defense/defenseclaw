// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"io/fs"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// respellActiveHome is activeHomeAsTilde with the Windows name comparison
// also available for a POSIX home (foldPOSIX), for a host whose file system
// names a file in any letter case (see pathCaseFoldHost).

// indexFoldedPrefix finds needle in text from byte offset from, comparing
// letters as a Windows file system does (see windowsLetterEqual), and returns
// the byte span of the match in text (which can differ in length from needle)
// or -1, -1. A match begins with the ASCII drive letter of needle, so most
// positions are rejected on one byte.

// foldedPrefixLength reports whether text starts with needle letter for letter
// under windowsLetterEqual, and the byte length of that prefix of text.

// windowsLetterEqual reports whether two letters of a Windows name are the same
// letter. Windows compares names through upper case, so a letter that
// upper-cases to the same letter as another is that letter even when Unicode
// simple case folding does not group them (dotless i and i). Letters grouped by
// simple case folding stay equal, as they always were here.

// cdTargets is every directory a cd or pushd with words leads to from the
// directories in from.

var activeStateTreeNames = []string{
	"cache", "hooks", "installer", "policies", "previous", "quarantine", "receipts", "registries",
}

var activeStateFileNames = []string{
	".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
	"device.key", "picked_connector", "custom-providers.json", "audit.db",
	"audit.db-wal", "audit.db-shm", "judge.db", "judge.db-wal", "judge.db-shm",
	"judge_bodies.db", "judge_bodies.db-wal", "judge_bodies.db-shm",
}

const maxStateBraceExpansions = 64

// stateRootedPath reports an absolute path of the shell: /x, or a drive
// path in slash form (Git Bash on Windows).

// stateDriveWord gives a Git Bash spelling of a drive path its slash form
// when the home is a drive home: C:\x and C:/x, and the MSYS /c/x.

// stateWordExpands reports a word with a pathname pattern or a brace list.

// stateHomePath places a word: a leading ~ is the active home, a relative
// word is under cwd. ok is false for a word with no static spelling.

// expandStateBraces expands bash brace lists ({a,b}, nested) of a word; a
// word with none, or more than maxStateBraceExpansions forms, is returned
// unchanged.
func expandStateBraces(word string) []string {
	forms := []string{word}
	for range maxStateBraceExpansions {
		changed := false
		var next []string
		for _, form := range forms {
			prefix, alternatives, suffix, ok := firstBraceList(form)
			if !ok {
				next = append(next, form)
				continue
			}
			changed = true
			for _, alternative := range alternatives {
				next = append(next, prefix+alternative+suffix)
			}
		}
		if !changed {
			return forms
		}
		if len(next) > maxStateBraceExpansions {
			return []string{word}
		}
		forms = next
	}
	return forms
}

// firstBraceList finds the first {x,y,...} group with a top-level comma.
func firstBraceList(word string) (prefix string, alternatives []string, suffix string, ok bool) {
	for start := 0; start < len(word); start++ {
		if word[start] != '{' {
			continue
		}
		depth, last := 0, start+1
		var parts []string
		for end := start; end < len(word); end++ {
			switch word[end] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					if len(parts) == 0 {
						end = len(word)
						break
					}
					parts = append(parts, word[last:end])
					return word[:start], parts, word[end+1:], true
				}
			case ',':
				if depth == 1 {
					parts = append(parts, word[last:end])
					last = end + 1
				}
			}
		}
	}
	return "", nil, "", false
}

const activeStateNameIndexLimit = 400000

const activeStateNameIndexTTL = 10 * time.Minute

var activeStateProtectedTrees = hookpaths.ActiveStateProtectedTrees

type activeStateNameIndex struct {
	built time.Time
	stamp string
	names map[string]struct{}
	// whole is set when a tree could not be read or the walk passed the
	// limit: every pattern then counts as a match.
	whole bool
}

var activeStateNameIndexes = struct {
	sync.Mutex
	byRoot map[string]*activeStateNameIndex
}{byRoot: map[string]*activeStateNameIndex{}}

// activeStateNamesOf returns the distinct file and directory names of the
// protected state under root (the root's own files and every protected
// tree, at any depth), walked once and reused (GAP-2267 pod check9: a
// size-capped walk per call counted every upgraded account's previous/ as
// a match and ran in the hook hot path).
func activeStateNamesOf(root string) *activeStateNameIndex {
	if runtime.GOOS == "windows" && strings.HasPrefix(root, "/") && actionfacts.DriveSlashPath(root[1:]) {

		root = root[1:]
	}
	stamp := activeStateNameIndexStamp(root)
	activeStateNameIndexes.Lock()
	defer activeStateNameIndexes.Unlock()
	if index, ok := activeStateNameIndexes.byRoot[root]; ok && index.stamp == stamp &&
		time.Since(index.built) < activeStateNameIndexTTL {
		return index
	}
	index := buildActiveStateNameIndex(root)
	index.stamp = stamp
	activeStateNameIndexes.byRoot[root] = index
	return index
}

// activeStateNameIndexStamp is the modification time of the root and of
// each protected tree directory.
func activeStateNameIndexStamp(root string) string {
	var stamp strings.Builder
	for _, name := range append([]string{""}, activeStateProtectedTrees...) {
		info, err := hookpaths.Stat(filepath.Join(root, name))
		if err != nil {
			stamp.WriteString("-;")
			continue
		}
		stamp.WriteString(info.ModTime().UTC().Format(time.RFC3339Nano))
		stamp.WriteByte(';')
	}
	return stamp.String()
}

func buildActiveStateNameIndex(root string) *activeStateNameIndex {
	index := &activeStateNameIndex{built: time.Now(), names: map[string]struct{}{}}
	entries, err := hookpaths.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return index
	}
	if err != nil {
		index.whole = true
		return index
	}
	seen := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			index.names[name] = struct{}{}
			continue
		}
		protected := false
		for _, tree := range activeStateProtectedTrees {
			protected = protected || name == tree
		}
		if !protected {
			continue
		}
		var walkDir func(string)
		walkDir = func(dir string) {
			if index.whole {
				return
			}
			dents, derr := hookpaths.ReadDir(dir)
			if derr != nil {
				index.whole = true
				return
			}
			for _, item := range dents {
				seen++
				if seen > activeStateNameIndexLimit {
					index.whole = true
					return
				}
				index.names[item.Name()] = struct{}{}
				if item.IsDir() {
					walkDir(filepath.Join(dir, item.Name()))
				}
			}
		}
		walkDir(filepath.Join(root, name))
		if index.whole {
			return index
		}
	}
	return index
}

// activeStateTreeHasName reports a file or directory of the protected
// state (the root's own files and its protected trees; not logs/ or the
// uv cache) whose name the find pattern matches. A tree that cannot be
// read counts as a match.
func activeStateTreeHasName(root, pattern string, fold bool) bool {
	index := activeStateNamesOf(root)
	if index.whole {
		return true
	}
	if fold {
		pattern = strings.ToLower(pattern)
	}
	for name := range index.names {
		if fold {
			name = strings.ToLower(name)
		}
		if matched, err := path.Match(pattern, name); err != nil || matched {
			return true
		}
	}
	return false
}

// activeStateTreeHasNameFor is activeStateTreeHasName with the hook
// client's answer (hookpaths.StateTreeHasName, read as the user) used
// first: a managed gateway cannot read the home, so its own index counts
// every pattern as a match (GAP-2404 pod check20).
func activeStateTreeHasNameFor(targets map[string]string, root, pattern string, fold bool) bool {
	if value, present := targets[hookpaths.StateTreeNameKey(root, pattern, fold)]; present {
		return value != "0"
	}
	return activeStateTreeHasName(root, pattern, fold)
}

// findPatternIsRegenerableBytecode reports a -name/-iname pattern that
// matches only Python bytecode (`*.pyc`, `*.pyo`, `*.py[co]`,
// `__pycache__`). Python writes it again on the next import, so a find
// from above the state root that removes it (`find ~ -name '*.pyc'
// -delete`, `find ~ -name __pycache__ -exec rm -rf {} +`) is ordinary
// cleanup, even though the saved venv under previous/ holds bytecode
// (GAP-2267 pod check9).
func findPatternIsRegenerableBytecode(pattern string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
	}
	switch pattern {
	case "*.pyc", "*.pyo", "*.py[co]", "*.py[oc]", "__pycache__":
		return true
	}
	return false
}

// staticWordText is the text of a word made only of literal and quoted
// literal parts (a printf format).
func staticWordText(word *syntax.Word) (string, bool) {
	var text strings.Builder
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit:

			for index := 0; index < len(typed.Value); index++ {
				if typed.Value[index] == '\\' && index+1 < len(typed.Value) {
					index++
				}
				text.WriteByte(typed.Value[index])
			}
		case *syntax.SglQuoted:
			if typed.Dollar {
				return "", false
			}
			text.WriteString(typed.Value)
		case *syntax.DblQuoted:
			for _, inner := range typed.Parts {
				literal, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				text.WriteString(literal.Value)
			}
		default:
			return "", false
		}
	}
	return text.String(), true
}

// withAwkInetRecordEffects carries a proven gawk record-to-network flow into
// the effect reading. awkprog proves the sole unguarded record action and a
// bounded list of static input files; the ordinary shell extractor then
// resolves those files and links each read to the send exactly as it does for
// the equivalent plain redirect. A sink without that proof adds no effects.
func withAwkInetRecordEffects(request trustedActionRequest, base effects.Result, opts effects.Options) effects.Result {
	if opts.Flavor != effects.FlavorPOSIX || len(base.Unknowns) != 0 ||
		request.Input.DialectHint != "" && request.Input.DialectHint != actionfacts.DialectPOSIX {
		return base
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok || !strings.Contains(command, "awk") {
		return base
	}
	facts := actionfacts.Analyze(request.Input)
	if facts.Parse.Status == actionfacts.StatusLimitExceeded {
		return base
	}
	var body string
	for _, command := range facts.Commands {
		if !actionfacts.IsAwkCall(command) || command.ParentCommandID != 0 ||
			command.ControlFlowUncertain {
			continue
		}
		reading := actionfacts.AwkCall(command).Read()
		if !reading.NetworkSink || !reading.NetworkRecordFlow || reading.Body == "" {
			continue
		}
		if body != "" {
			return base
		}
		body = reading.Body
	}
	if body == "" {
		return base
	}
	projected := effects.Extract(effects.Call{Surface: effects.SurfaceShell,
		Tool: request.Input.Tool, Command: body}, opts)
	if len(projected.Unknowns) != 0 {
		return base
	}
	sentRead := false
	for i, effect := range projected.Effects {
		if effect.Kind == effects.KindRead {
			if flow, _ := effectReadFlowTo(projected, i); flow == decide.FlowSent {
				sentRead = true
				break
			}
		}
	}
	if !sentRead {
		return base
	}
	offset := len(base.Effects)
	extra := make([]effects.Effect, 0, len(projected.Effects))
	for _, effect := range projected.Effects {
		if effect.Data != nil {
			data := *effect.Data
			data.Sources = append([]effects.Source(nil), data.Sources...)
			for i := range data.Sources {
				if data.Sources[i].Kind == effects.SourceEffect {
					if data.Sources[i].Effect <= 0 || data.Sources[i].Effect > len(projected.Effects) {
						return base
					}
					data.Sources[i].Effect += offset
				}
			}
			effect.Data = &data
		}
		extra = append(extra, effect)
	}
	base.Effects = append(base.Effects, extra...)
	return base
}

// pieces judged so far, for capFloorMaxTwins
// stopped holds the caps the floor itself stopped at, in the call or in
// any of its pieces: a piece it left unjudged that may name a target
// (more than capFloorMaxTwins of them, a nest past capFloorMaxDepth, a
// statement or a body past its size bound, the middle of a call too big
// to cut), or a piece whose own analysis hit a bound. The call owner
// reports them as one truncation (the bound rule), so no limit of the
// floor is a silent allow (rel-1-0-10:GAP-0690).

// clientWriteTargets returns the hook client's resolved targets for one write
// operand, given the operand as written and its spellings (resolved, as
// written, normalized), in the order to try them.
//
// Every exact key comes first, in spelling order, as on every system: the
// client keys its map by the operand as it was written.
//
// On Windows the native spelling of the same operand is looked up after
// that. The POSIX reading of a call (a Git Bash Bash tool, or a PowerShell
// call the partial reading places with forward slashes) spells
// C:/Users/u/.defenseclaw/config.yaml where the client keyed
// C:\Users\u\.defenseclaw\config.yaml, so a managed gateway, which may not
// resolve the user home itself, found no target and proved no state write
// (rel-1-0-10:GAP-0982). Only the separators change, and only of a spelling
// the filesystem walk resolves. When the operand as written has a ..
// component, a spelling the analysis cleaned lexically names another file:
// across a junction jx\..\.defenseclaw is the state, while the cleaned
// .\.defenseclaw is an ordinary folder the same call may write first, whose
// entry would then answer for the state write (rel-1-0-10:GAP-1006). Such an
// operand is respelled only as written.
func clientWriteTargets(targets map[string]string, written string, spellings ...string) []string {
	var found []string
	for _, spelling := range spellings {
		if value, ok := targets[spelling]; ok {
			found = append(found, value)
		}
	}
	if runtime.GOOS != "windows" {
		return found
	}
	if hasDotDotSegment(written) {
		spellings = []string{written}
	}
	for _, spelling := range spellings {
		native := filepath.FromSlash(spelling)
		if spelling == "" || native == spelling {
			continue
		}
		if _, resolved := hookpaths.ResolveWriteTarget(native); !resolved {
			continue
		}
		if value, ok := targets[native]; ok {
			found = append(found, value)
		}
	}
	return found
}

// hasDotDotSegment reports a .. component under either separator.
func hasDotDotSegment(path string) bool {
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

const conflictingToolArgumentsRuleID = "TOOL-ARGS-CONFLICT"

const conflictingToolArgumentsTitle = "Conflicting tool arguments: more than one key names the same argument, so the call cannot be verified"

const maxConflictingToolArgumentCandidates = 16

type conflictingToolArgumentSource struct {
	raw     json.RawMessage
	project func(json.RawMessage) actionfacts.Input
}

// dotDotWalkSpelling is the walk spelling of a write operand with a ..
// component, as the hook client keys it on every system: the operand when
// it is absolute, else the operand joined to the call's directory, uncleaned.
// ok is false for any other operand, and for a relative one whose join does
// not clean to the path fact's resolved path (an operand placed after a cd
// keeps its lexical reading), as for stateWalkSpelling.

// dotDotWalkCWD is the directory the hook client keyed the call's operands
// in: the call's cwd, else the directory a static cd placed a simple command
// in, else the client's own cwd from its map.

// windowsNameFold spells a Windows name in the lower case the rules write.
// Windows compares names through upper case, so a letter that is not ASCII
// but upper-cases or case-folds to an ASCII letter (long s, Kelvin sign,
// dotless i) names the same file as that letter. strings.ToLower alone leaves
// those letters as they are, and the ASCII-only rule expressions miss them.
func windowsNameFold(name string) string {
	ascii := true
	for index := 0; index < len(name) && ascii; index++ {
		ascii = name[index] < utf8.RuneSelf
	}
	if ascii {
		return strings.ToLower(name)
	}
	return strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		if upper := unicode.ToUpper(r); upper < unicode.MaxASCII {
			return unicode.ToLower(upper)
		}
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < unicode.MaxASCII {
				return unicode.ToLower(folded)
			}
		}
		return unicode.ToLower(r)
	}, name)
}
