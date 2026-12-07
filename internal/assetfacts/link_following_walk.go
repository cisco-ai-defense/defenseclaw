// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
// others), never as a named read. A walk or pattern listing stopped by a
// size bound (the entries of the call, the entries of a folder, the depth) is
// judged once the walks of the call end (finishWalks): one that met a link
// leaves links unread and is recorded as one whose links are unproven
// (UnprovenLinkNote); one that met no link is only a tree not read to the end
// (WalkLimitNote), which never blocks. The links one call reads are bounded
// too (maxLinkWalkReads), so the walk of a tree of many ordinary links (a
// pnpm node_modules) ends well inside the hook's answer time; past that bound
// the tree is not read to the end (WalkLimitNote without linked), as ruled
// for 1.0.12, whatever the walk met. A folder that is missing or cannot be
// read is not walked and proves nothing either way: the program reads nothing
// through it.

const (
	// maxLinkWalkEntries bounds the entries the walks of one call read, over
	// every root, and maxLinkWalkDepth the depth below a root.
	maxLinkWalkEntries = 50000
	maxLinkWalkDepth   = 64
	// maxLinkWalkReads bounds the links the walks and pattern listings of one
	// call read. Measured on a pnpm-like tree of 1,000 packages and 6,000
	// links, a link-following search stopped at 2,000 links answers in about
	// 1.1 s on a Windows test host and about 90 ms on an idle Linux host,
	// under a third of the hook's 3.5 s answer time; a smaller bound would
	// put more ordinary trees on the not-checked alert.
	maxLinkWalkReads = 2000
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
				if !slices.Contains(roots, root) {
					roots = append(roots, root)
				}
			}
		}
	}
	return roots
}

// walkUnproven records the call as one whose links are not all shown because
// a walk that met a link stopped at a bound (WalkLimitNote with linked set).
func (s *entryScan) walkUnproven() {
	if s.unproven {
		return
	}
	s.unproven = true
	switch {
	case WalkLimitNote != nil:
		WalkLimitNote(true)
	case UnprovenLinkNote != nil:
		UnprovenLinkNote()
	}
}

// walkLimitHit records that the walk or pattern listing running now stopped
// at a size bound. What that means for the call is decided when the walk
// ends (endWalk), by whether that walk met a link.
func (s *entryScan) walkLimitHit() {
	s.walkHit = true
}

// endWalk judges the walk or pattern listing that ran last, on its own
// (rel-1-0-6:GAP-1055 ruling): one that met a link and then stopped at a
// bound may have left a link to a skill folder unread (boundLinked); one
// that met no link is a tree not read to the end (boundPlain), whatever
// another walk of the same call met. It is called before each walk starts
// and once the walks end, so a call of several walks judges each.
func (s *entryScan) endWalk() {
	switch {
	case s.walkHit && s.walkLinkMet:
		s.boundLinked = true
	case s.walkHit:
		s.boundPlain = true
	}
	s.walkHit, s.walkLinkMet = false, false
}

// finishWalks judges the size bounds the walks of the call stopped at: a
// walk that met a link and then stopped at a bound leaves the call's links
// unproven (UnprovenLinkNote); a walk that met no link, and the links of the
// call past maxLinkWalkReads, are a tree not read to the end (WalkLimitNote),
// which never blocks.
func (s *entryScan) finishWalks() {
	s.endWalk()
	switch {
	case s.boundLinked:
		s.walkUnproven()
	case !s.boundPlain && !s.linkReadsHit:
	case WalkLimitNote != nil:
		WalkLimitNote(false)
	}
}

// countLinkRead counts one link a walk or pattern listing is about to read
// against maxLinkWalkReads; past it no further link of the call is read
// (linkReadsHit), and finishWalks records the tree as not read to the end.
func (s *entryScan) countLinkRead() bool {
	if s.linkReadsHit {
		return false
	}
	s.linkReads++
	if s.walkBound.Within(capbound.Items, s.linkReads, maxLinkWalkReads) {
		return true
	}
	s.linkReadsHit = true
	return false
}

// WalkLimitNote tells the hook call that a link-following tree read or a
// glob word of the request stopped at a size bound of the walk. linked says
// the walk met a link first, so the call's links are unproven
// (SkillLinksUnproven); without it the tree was only not read to the end,
// which the gateway judges by its tier, never with a block. The hookpaths
// package, which keeps the call, sets it at start.
var WalkLimitNote func(linked bool)

// countEntry counts one entry read by a walk or a pattern word against the
// call's bound; past it the walks stop (walkLimitHit).
func (s *entryScan) countEntry() bool {
	s.walked++
	if s.walkBound.Within(capbound.Items, s.walked, maxLinkWalkEntries) {
		return true
	}
	s.walkLimitHit()
	return false
}

// resolvedSkillRoots is skillRoots with their links resolved, once per call:
// every link of a walk is compared with them.
func (s *entryScan) resolvedSkillRoots(skillRoots []string) []string {
	if s.rootsResolved == nil {
		s.rootsResolved = make([]string, 0, len(skillRoots))
		for _, root := range skillRoots {
			s.rootsResolved = append(s.rootsResolved, ResolveLinks(root))
		}
	}
	return s.rootsResolved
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
//
// A link is resolved once. Only a link whose folder is spelled with a skill
// folder in it is read for skills/<name> pairs (reached), and the skill roots
// are resolved once per call (resolvedSkillRoots), so a tree of ordinary
// links (a pnpm node_modules) costs one resolution per link.
func (s *entryScan) linkReach(path, dirReal string, skillRoots []string) (refs []FolderRef, follow bool, real string) {
	if !s.countLinkRead() {
		return nil, false, ""
	}
	s.walkLinkMet = true
	if !shareAnswers(path) {
		return nil, false, ""
	}
	// The target quickLinkTarget gives is the link resolved, so asking its
	// share is the check readableTarget makes, without resolving every part
	// of the path again.
	real, isDir, quick := s.quickLinkTarget(path, dirReal, skillRoots)
	if quick {
		if !shareAnswers(real) {
			return nil, false, ""
		}
		return nil, isDir, real
	}
	if !readableTarget(path) {
		return nil, false, ""
	}
	real = ResolveLinks(path)
	if mayNameSkillFolder(real) {
		for _, ref := range s.reached(path) {
			if ref.Linked {
				ref.BareOperand = false
				ref.Unmodeled = true
				refs = append(refs, ref)
			}
		}
		if len(refs) > 0 {
			return refs, false, real
		}
	}
	for _, resolvedRoot := range s.resolvedSkillRoots(skillRoots) {
		if !pathWithin(resolvedRoot, real) && !sameWindowsDirectoryAncestor(real, resolvedRoot) {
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
		return refs, false, real
	}
	info, err := fsStat(path)
	isDir = err == nil && info.IsDir()
	if isDir {
		// A fully resolved ordinary directory can be the target of many
		// different links in a package tree. The next link can use the same
		// checked directory as its quick-path anchor instead of resolving
		// every component again. Root and skill-folder checks above ran first.
		s.realDirs[real] = true
		s.checkedRealDirs[real] = info
	}
	return nil, isDir, real
}

// maxQuickLinkParts bounds the parts of a link target quickLinkTarget reads
// below the folder it starts from.
const maxQuickLinkParts = 8

// quickLinkTarget resolves the link at path, in a folder whose links are
// resolved (dirReal, "" when not known), without resolving every part of the
// path again: its target is read once and placed below the closest folder the
// walks of this call already resolved (s.realDirs), and only the parts after
// that folder are examined, none of which may be a link. ok is false, and
// the caller resolves the link in full, for any other link: a target with a
// ".." after its first name, one that names a skill (its spelling holds
// "skill"), one whose closest resolved folder holds a skill root or is in
// one, or one with a part that is a link or cannot be examined. A link of a
// tree of ordinary links (pnpm) then costs one read of the link and a few
// examinations of its parts. isDir says the target is a folder: a resolved
// folder, or what the examination of its last part showed.
func (s *entryScan) quickLinkTarget(path, dirReal string, skillRoots []string) (target string, isDir, ok bool) {
	if dirReal == "" {
		return "", false, false
	}
	target, err := fsReadlink(path)
	if err != nil || target == "" {
		return "", false, false
	}
	if !filepath.IsAbs(target) && (filepath.VolumeName(target) != "" || strings.HasPrefix(filepath.ToSlash(target), "/")) {
		// On Windows a target rooted with no drive (\x) is on the volume of
		// the link, and one with a drive and no root (C:x) is in the working
		// folder of that drive: neither is below the folder of the link. The
		// full resolution places it.
		return "", false, false
	}
	if !filepath.IsAbs(target) {
		parts := strings.Split(filepath.ToSlash(target), "/")
		for len(parts) > 0 && parts[0] == ".." {
			parts = parts[1:]
		}
		if slices.Contains(parts, "..") {
			return "", false, false
		}
		target = filepath.Join(dirReal, target)
	} else if strings.Contains(filepath.ToSlash(target), "/../") || strings.HasSuffix(filepath.ToSlash(target), "/..") {
		return "", false, false
	}
	target = filepath.Clean(target)
	if mayNameSkillFolder(target) {
		return "", false, false
	}
	known := target
	var rest []string
	for !s.realDirs[known] {
		parent := filepath.Dir(known)
		if parent == known || len(rest) == maxQuickLinkParts {
			return "", false, false
		}
		rest = append(rest, filepath.Base(known))
		known = parent
	}
	if saved, ok := s.checkedRealDirs[known]; ok {
		if !shareAnswers(known) {
			return "", false, false
		}
		current, err := fsStat(known)
		if err != nil || !os.SameFile(saved, current) {
			// An agent may replace the target directory or any ancestor
			// between two links in one call. A spelling alone is not proof
			// that the ordinary directory we checked still occupies it.
			return "", false, false
		}
	}
	for _, root := range s.resolvedSkillRoots(skillRoots) {
		if pathWithin(root, known) || pathWithin(known, root) {
			return "", false, false
		}
	}
	at, isDir := known, true
	for i := len(rest) - 1; i >= 0; i-- {
		at = filepath.Join(at, rest[i])
		if !shareAnswers(at) {
			return "", false, false
		}
		info, err := fsLstat(at)
		if err != nil || isLinkEntry(info.Mode()) {
			return "", false, false
		}
		isDir = info.IsDir()
		if isDir {
			// A folder with no link on its way is resolved as spelled.
			s.realDirs[at] = true
		}
	}
	return target, isDir, true
}

// mayNameSkillFolder reports a spelling in which skillFolderRefsIn may find
// a skills/<name> pair, or which ends at a skill root. Use its EqualFold rule
// for path components: a parent whose unrelated name contains "skill" does
// not make every ordinary link below it take the slow resolution path.
func mayNameSkillFolder(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if strings.EqualFold(part, "skills") {
			return true
		}
	}
	return false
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

// sameWindowsDirectoryAncestor recognizes a target reached through a UNC
// spelling of the same Windows directory as a configured drive-spelled skill
// root, or one of its parents. filepath.Rel cannot cross those volumes. Only
// an identity match permits listing the skill root; an unavailable share is
// never queried for its file identity.
func sameWindowsDirectoryAncestor(target, root string) bool {
	if runtime.GOOS != "windows" || strings.EqualFold(filepath.VolumeName(target), filepath.VolumeName(root)) {
		return false
	}
	if !shareAnswers(target) || !shareAnswers(root) {
		return false
	}
	targetInfo, err := fsStat(target)
	if err != nil || !targetInfo.IsDir() {
		return false
	}
	for dir := root; ; {
		if info, err := fsStat(dir); err == nil && info.IsDir() && os.SameFile(targetInfo, info) {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// unmodeledLinkTree walks the tree under root as a search that follows links
// does and lists the skill folders its links lead into (linkReach). A folder
// is walked once per call, so a loop of links ends.
func (s *entryScan) unmodeledLinkTree(root string, skillRoots []string, have int) []FolderRef {
	type step struct {
		dir, real string
		depth     int
	}
	s.endWalk()
	defer s.endWalk()
	var refs []FolderRef
	queue := []step{{dir: root}}
	// A root that is itself a link (grep -R x lnk, a link to a skill root)
	// is read as the folder it leads to.
	if info, err := fsLstat(root); err == nil && isLinkEntry(info.Mode()) {
		found, follow, _ := s.linkReach(root, "", skillRoots)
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
		real := current.real
		if real == "" {
			real = ResolveLinks(current.dir)
		}
		if s.walkSeen[real] {
			continue
		}
		s.walkSeen[real] = true
		s.realDirs[real] = true
		if !s.walkBound.Within(capbound.Depth, current.depth, maxLinkWalkDepth) {
			s.walkLimitHit()
			continue
		}
		entries, complete, ok := s.readEntries(current.dir)
		if !ok {
			continue
		}
		if !complete {
			s.walkBound.Hit(capbound.Items)
			s.walkLimitHit()
		}
		for _, entry := range entries {
			if !s.countEntry() {
				return refs
			}
			path := filepath.Join(current.dir, entry.Name())
			switch mode := entry.Type(); {
			case isLinkEntry(mode):
				found, follow, linkReal := s.linkReach(path, real, skillRoots)
				if s.linkReadsHit {
					return refs
				}
				for _, ref := range found {
					if !s.unmodeledRoom(have + len(refs)) {
						return refs
					}
					refs = append(refs, ref)
				}
				if follow {
					queue = append(queue, step{path, linkReal, current.depth + 1})
				}
			case mode.IsDir():
				// A folder that is no link is the folder it is in, resolved,
				// and its name.
				queue = append(queue, step{path, filepath.Join(real, entry.Name()), current.depth + 1})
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
// The words in listed were listed already (by the standalone hook) and are
// not listed again.
func (s *entryScan) unmodeledPatternRefs(line, cwd string, skillRoots []string, have int, listed map[string]bool) []FolderRef {
	var refs []FolderRef
	seen := map[string]bool{}
	defer s.endWalk()
	for _, word := range patternWords(line) {
		if listed[word] {
			continue
		}
		dir, part, ok := s.patternFolder(word, cwd)
		if !ok || seen[dir+"\x00"+part] {
			continue
		}
		seen[dir+"\x00"+part] = true
		// Each listing is a walk of its own.
		s.endWalk()
		entries, complete, listed := s.readEntries(dir)
		if !listed {
			continue
		}
		if !complete {
			s.walkLimitHit()
		}
		for _, entry := range entries {
			if !s.countEntry() {
				return refs
			}
			if !isLinkEntry(entry.Type()) || !patternMayMatch(part, entry.Name()) {
				continue
			}
			found, _, _ := s.linkReach(filepath.Join(dir, entry.Name()), "", skillRoots)
			if s.linkReadsHit {
				return refs
			}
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

// patternWordsIn reports a word of line with a glob or brace pattern, so a
// line with none asks nothing before its pattern refs are read.
func patternWordsIn(line string) bool {
	return strings.ContainsAny(line, "*?[{") && len(patternWords(line)) > 0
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
// ok is false past limit words, and for a sequence this does not expand
// exactly (a step, a zero-padded number, a range past maxBraceWords): a doubt
// counts as a match.
func expandBraces(part string, limit int) (words []string, ok bool) {
	open, end, alternatives, doubt := firstBraceGroup(part)
	if doubt {
		return nil, false
	}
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
// of the } that closes it, and its words (nil when it is not a group). doubt
// is set for a sequence group braceSequence cannot expand exactly.
func firstBraceGroup(part string) (open, end int, alternatives []string, doubt bool) {
	open = strings.IndexByte(part, '{')
	if open < 0 {
		return -1, -1, nil, false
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
					return open, i, words, false
				}
				sequence, exact := braceSequence(part[open+1 : i])
				return open, i, sequence, !exact
			}
		case ',':
			if depth == 1 {
				words = append(words, part[last:i])
				last = i + 1
			}
		}
	}
	// An unclosed brace is text.
	return -1, -1, nil, false
}

// braceSequence expands a..b of two numbers or two single letters; nil for
// any other text. exact is false for a body bash may expand as a sequence that
// this does not: a step (a..b..c), a zero-padded number (01..10), a range of
// more than maxBraceWords words, or two ends that are not both numbers or
// both letters.
func braceSequence(body string) (words []string, exact bool) {
	from, to, found := strings.Cut(body, "..")
	if !found {
		return nil, true
	}
	if strings.Contains(to, "..") || from == "" || to == "" {
		return nil, false
	}
	if a, errA := strconv.Atoi(from); errA == nil {
		b, errB := strconv.Atoi(to)
		if errB != nil || absInt(b-a) >= maxBraceWords || zeroPadded(from) || zeroPadded(to) {
			return nil, false
		}
		for i, step := a, signInt(b-a); ; i += step {
			words = append(words, strconv.Itoa(i))
			if i == b {
				return words, true
			}
		}
	}
	if len(from) != 1 || len(to) != 1 {
		return nil, false
	}
	for c, step := int(from[0]), signInt(int(to[0])-int(from[0])); ; c += step {
		words = append(words, string(rune(c)))
		if c == int(to[0]) {
			return words, true
		}
	}
}

// zeroPadded reports a number bash pads its sequence to (01, -01).
func zeroPadded(number string) bool {
	number = strings.TrimPrefix(number, "-")
	return len(number) > 1 && number[0] == '0'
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
