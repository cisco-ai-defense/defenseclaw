// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	capbound "github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// Two constructs reach a skill folder by no name the command line holds
// (rel-1-0-6:GAP-1055): a tree read that follows links (grep -R, rg -L, tar -h,
// cp -L, rsync -L, zip -r, find -L -exec) reads the folder behind every link
// of the tree it walks, and a glob or brace word (lnk-h*, */SKILL.md,
// lnk-{a,b}) names the entries the shell expands it to. Neither is modeled: a
// skill folder reached that way is reported as an unmodeled reference
// (FolderRef.Unmodeled), which the gateway judges with the existing
// links-unproven decision when that skill is denied or held (refused in a
// managed deployment and the strict tier, allowed with an alert in the
// others), never as a named read. A walk stopped by its counted bound is
// recorded as one whose links are unproven (UnprovenLinkNote). A folder that is
// missing or cannot be read is not walked and proves nothing either way: the
// program reads nothing through it.

const (
	// maxLinkWalkEntries bounds the entries the walks of one call read, over
	// every root, and maxLinkWalkDepth the depth below a root.
	maxLinkWalkEntries = 50000
	maxLinkWalkDepth   = 64
	// maxUnmodeledRefs bounds the skill folders one call reports this way.
	maxUnmodeledRefs = 64
)

// mayFollowLinks is a cheap test that a command text names a program of the
// actionfacts.FollowsLinks table, so a call that names none is not analyzed.
func mayFollowLinks(text string) bool {
	lower := strings.ToLower(text)
	for _, program := range []string{"grep", "rg", "tar", "cp", "rsync", "zip", "find"} {
		if strings.Contains(lower, program) {
			return true
		}
	}
	return false
}

// linkFollowingRoots lists the folders the command fields of a call walk with
// links followed.
func linkFollowingRoots(fields []inputField, tool, home, cwd string) []string {
	var roots []string
	for _, field := range fields {
		if !kindOfField(tool, field.key).isCommandField() {
			continue
		}
		input := actionfacts.Input{Command: field.text, Argv: field.argv, CWD: cwd, ActiveHome: home}
		if field.argv != nil {
			input.Command = ""
		} else if !mayFollowLinks(field.text) {
			continue
		}
		if found, ok := actionfacts.TreeWalkRoots(actionfacts.Analyze(input), cwd, home); ok {
			for _, root := range found {
				if !containsPath(roots, root) {
					roots = append(roots, root)
				}
			}
		}
	}
	return roots
}

func containsPath(list []string, path string) bool {
	for _, have := range list {
		if have == path {
			return true
		}
	}
	return false
}

// walkUnproven records the call as one whose links are not all shown.
func (s *entryScan) walkUnproven() {
	if s.unproven {
		return
	}
	s.unproven = true
	if UnprovenLinkNote != nil {
		UnprovenLinkNote()
	}
}

// countEntry counts one entry read by a walk or a pattern word against the
// call's bound; past it the call's links are unproven.
func (s *entryScan) countEntry() bool {
	s.walked++
	if s.walkBound.Within(capbound.Items, s.walked, maxLinkWalkEntries) {
		return true
	}
	s.walkUnproven()
	return false
}

// unmodeledRoom says another reference fits; past the bound the call's links
// are unproven.
func (s *entryScan) unmodeledRoom(have int) bool {
	if s.walkBound.Within(capbound.Paths, have+1, maxUnmodeledRefs) {
		return true
	}
	s.walkUnproven()
	return false
}

// readEntries lists dir with entry types. ok is false for a folder that is
// missing, cannot be read, or is on a share that may not be asked.
func (s *entryScan) readEntries(dir string) (entries []fs.DirEntry, complete, ok bool) {
	if !filepath.IsAbs(dir) || !readableTarget(dir) {
		return nil, false, false
	}
	f, err := fsOpen(dir)
	if err != nil {
		return nil, false, false
	}
	defer f.Close()
	entries, _ = f.ReadDir(maxListedEntries + 1)
	if len(entries) > maxListedEntries {
		return entries[:maxListedEntries], false, true
	}
	return entries, true, true
}

// isLinkEntry reports an entry that leads elsewhere: a symbolic link, or a
// Windows junction (reported as irregular).
func isLinkEntry(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// linkReach lists the skill folders the link at path leads into, marked
// unmodeled: the folder it ends in when that is in a skill folder, and every
// skill folder of a skill root the link ends in or above (a link to
// ~/.claude/skills or to ~/.claude). follow says the link ends in a folder
// that is neither, which a walk reads in turn.
func (s *entryScan) linkReach(path string, skillRoots []string) (refs []FolderRef, follow bool) {
	for _, ref := range s.reached(path) {
		if ref.Linked {
			ref.BareOperand = false
			ref.Unmodeled = true
			refs = append(refs, ref)
		}
	}
	if len(refs) > 0 || !readableTarget(path) {
		return refs, false
	}
	real := ResolveLinks(path)
	for _, root := range skillRoots {
		resolvedRoot := ResolveLinks(root)
		if !pathWithin(resolvedRoot, real) {
			continue
		}
		listed := s.entries(resolvedRoot)
		if !listed.complete {
			s.walkUnproven()
		}
		for _, name := range listed.names {
			refs = append(refs, FolderRef{Dir: filepath.Join(resolvedRoot, name), Name: name, Linked: true, Unmodeled: true})
		}
	}
	if len(refs) > 0 {
		return refs, false
	}
	info, err := fsStat(path)
	return nil, err == nil && info.IsDir()
}

// pathWithin reports that path is dir or a folder below it.
func pathWithin(path, dir string) bool {
	path, dir = filepath.Clean(path), filepath.Clean(dir)
	if path == dir {
		return true
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// unmodeledLinkTree walks the tree under root as a search that follows links
// does and lists the skill folders its links lead into (linkReach). A folder
// is walked once per call, so a loop of links ends.
func (s *entryScan) unmodeledLinkTree(root string, skillRoots []string, have int) []FolderRef {
	type step struct {
		dir   string
		depth int
	}
	var refs []FolderRef
	queue := []step{{dir: root}}
	// A root that is itself a link (grep -R x lnk, a link to a skill root)
	// is read as the folder it leads to.
	if info, err := fsLstat(root); err == nil && isLinkEntry(info.Mode()) {
		found, follow := s.linkReach(root, skillRoots)
		for _, ref := range found {
			if !s.unmodeledRoom(have + len(refs)) {
				return refs
			}
			refs = append(refs, ref)
		}
		if !follow {
			queue = nil
		}
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		real := ResolveLinks(current.dir)
		if s.walkSeen[real] {
			continue
		}
		s.walkSeen[real] = true
		if !s.walkBound.Within(capbound.Depth, current.depth, maxLinkWalkDepth) {
			s.walkUnproven()
			continue
		}
		entries, complete, ok := s.readEntries(current.dir)
		if !ok {
			continue
		}
		if !complete {
			s.walkBound.Hit(capbound.Items)
			s.walkUnproven()
		}
		for _, entry := range entries {
			if !s.countEntry() {
				return refs
			}
			path := filepath.Join(current.dir, entry.Name())
			switch mode := entry.Type(); {
			case isLinkEntry(mode):
				found, follow := s.linkReach(path, skillRoots)
				for _, ref := range found {
					if !s.unmodeledRoom(have + len(refs)) {
						return refs
					}
					refs = append(refs, ref)
				}
				if follow {
					queue = append(queue, step{path, current.depth + 1})
				}
			case mode.IsDir():
				queue = append(queue, step{path, current.depth + 1})
			}
		}
	}
	return refs
}

// unmodeledPatternRefs lists the skill folders the glob and brace words of a
// command line may name through a link: for each word with a pattern, the
// links of the folder its first pattern part is in whose names that part may
// match (lnk-h*, lnk-[!x]eld, lnk-{held,ok}, */SKILL.md). A word with an
// expansion in front of the pattern ($PWD/lnk-*) names no folder this reads.
func (s *entryScan) unmodeledPatternRefs(line, cwd string, skillRoots []string, have int) []FolderRef {
	var refs []FolderRef
	seen := map[string]bool{}
	for _, word := range patternWords(line) {
		dir, part, ok := s.patternFolder(word, cwd)
		if !ok || seen[dir+"\x00"+part] {
			continue
		}
		seen[dir+"\x00"+part] = true
		entries, complete, listed := s.readEntries(dir)
		if !listed {
			continue
		}
		if !complete {
			s.walkUnproven()
		}
		for _, entry := range entries {
			if !s.countEntry() {
				return refs
			}
			if !isLinkEntry(entry.Type()) || !patternMayMatch(part, entry.Name()) {
				continue
			}
			found, _ := s.linkReach(filepath.Join(dir, entry.Name()), skillRoots)
			for _, ref := range found {
				if !s.unmodeledRoom(have + len(refs)) {
					return refs
				}
				refs = append(refs, ref)
			}
		}
	}
	return refs
}

// patternWords lists the words of a command line whose glob or brace pattern
// the shell expands: a pattern character inside quotes is a literal (a quoted
// regular expression of grep is no file name).
func patternWords(line string) []string {
	var words []string
	var current strings.Builder
	var quote byte
	open := false
	flush := func() {
		if current.Len() > 0 && open {
			words = append(words, current.String())
		}
		current.Reset()
		open = false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && quote != '\'' && i+1 < len(line):
			i++
			current.WriteByte(line[i])
		case (c == '"' || c == '\'') && (quote == 0 || quote == c):
			if quote == 0 {
				quote = c
			} else {
				quote = 0
			}
		case quote == 0 && strings.IndexByte(" \t\r\n;|&()<>`", c) >= 0:
			flush()
		default:
			if quote == 0 && strings.IndexByte("*?[{", c) >= 0 {
				open = true
			}
			current.WriteByte(c)
		}
	}
	flush()
	return words
}

// hasPattern reports a path part the shell expands: a * or ?, a bracket class
// that closes, or a brace group with a comma or a range in it.
func hasPattern(part string) bool {
	if strings.ContainsAny(part, "*?") {
		return true
	}
	if open := strings.IndexByte(part, '['); open >= 0 && strings.IndexByte(part[open+1:], ']') > 0 {
		return true
	}
	if open := strings.IndexByte(part, '{'); open >= 0 {
		if end := strings.IndexByte(part[open:], '}'); end > 0 {
			body := part[open+1 : open+end]
			return strings.Contains(body, ",") || strings.Contains(body, "..")
		}
	}
	return false
}

// patternFolder splits a word with a glob or brace pattern into the folder its
// first pattern part is in and that part.
func (s *entryScan) patternFolder(word, cwd string) (dir, part string, ok bool) {
	path := expandHome(trimExtendedPrefix(strings.ReplaceAll(word, "\\", "/")), s.home, s.account)
	path = filepath.ToSlash(path)
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if !hasPattern(p) {
			continue
		}
		prefix := strings.Join(parts[:i], "/")
		if strings.ContainsAny(prefix, "$`~") || strings.ContainsAny(p, "$`") {
			return "", "", false
		}
		switch {
		case i == 0:
			dir = cwd
		case prefix == "" && strings.HasPrefix(path, "/"):
			dir = string(filepath.Separator)
		case filepath.IsAbs(filepath.FromSlash(prefix)):
			dir = filepath.FromSlash(prefix)
		default:
			dir = filepath.Join(cwd, filepath.FromSlash(prefix))
		}
		return filepath.Clean(dir), p, p != ""
	}
	return "", "", false
}

// patternMayMatch reports that the shell may expand pattern to name. Brace
// groups are expanded to their words first (lnk-{held,ok}, d{1..3}); a pattern
// with more words than maxBraceWords, or one Match cannot read, matches every
// name: the reach is unmodeled, so a doubt counts as a match.
func patternMayMatch(pattern, name string) bool {
	words, ok := expandBraces(pattern, maxBraceWords)
	if !ok {
		return true
	}
	for _, word := range words {
		matched, err := filepath.Match(strings.ReplaceAll(word, "[!", "[^"), name)
		if matched || err != nil {
			return true
		}
	}
	return false
}

// maxBraceWords bounds the words one pattern part expands to.
const maxBraceWords = 256

// expandBraces expands the brace groups of a path part as bash does: a group
// with a comma at its own level is its comma-separated words, a group a..b of
// two numbers or two letters is that sequence, and any other group is text.
// ok is false past limit words.
func expandBraces(part string, limit int) (words []string, ok bool) {
	open, end, alternatives := firstBraceGroup(part)
	if open < 0 {
		return []string{part}, true
	}
	prefix, suffix := part[:open], part[end+1:]
	if alternatives == nil {
		// Not a group: its text stays, and the groups after it expand.
		rest, ok := expandBraces(suffix, limit)
		if !ok {
			return nil, false
		}
		for _, word := range rest {
			words = append(words, part[:end+1]+word)
		}
		return words, true
	}
	for _, alternative := range alternatives {
		expanded, ok := expandBraces(prefix+alternative+suffix, limit-len(words))
		if !ok || len(words)+len(expanded) > limit {
			return nil, false
		}
		words = append(words, expanded...)
	}
	return words, true
}

// firstBraceGroup finds the first brace group of part: the index of its { and
// of the } that closes it, and its words (nil when it is not a group).
func firstBraceGroup(part string) (open, end int, alternatives []string) {
	open = strings.IndexByte(part, '{')
	if open < 0 {
		return -1, -1, nil
	}
	depth, last := 0, open+1
	var words []string
	for i := open; i < len(part); i++ {
		switch part[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				words = append(words, part[last:i])
				if len(words) > 1 {
					return open, i, words
				}
				return open, i, braceSequence(part[open+1 : i])
			}
		case ',':
			if depth == 1 {
				words = append(words, part[last:i])
				last = i + 1
			}
		}
	}
	// An unclosed brace is text.
	return -1, -1, nil
}

// braceSequence expands a..b of two numbers or two single letters; nil for
// any other text.
func braceSequence(body string) []string {
	from, to, found := strings.Cut(body, "..")
	if !found || strings.Contains(to, "..") {
		return nil
	}
	if a, errA := strconv.Atoi(from); errA == nil {
		b, errB := strconv.Atoi(to)
		if errB != nil || absInt(b-a) >= maxBraceWords {
			return nil
		}
		var words []string
		for i, step := a, signInt(b-a); ; i += step {
			words = append(words, strconv.Itoa(i))
			if i == b {
				return words
			}
		}
	}
	if len(from) != 1 || len(to) != 1 {
		return nil
	}
	var words []string
	for c, step := int(from[0]), signInt(int(to[0])-int(from[0])); ; c += step {
		words = append(words, string(rune(c)))
		if c == int(to[0]) {
			return words
		}
	}
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func signInt(n int) int {
	if n < 0 {
		return -1
	}
	return 1
}
