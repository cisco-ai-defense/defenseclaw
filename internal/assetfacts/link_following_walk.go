// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A search that follows links (grep -R, rg -L, tar -h, cp -L, rsync -L,
// zip) reads the file behind every link of the folders it walks, by no name
// the command line holds: grep -R x . reads the skill folder a link of the
// project leads to (rel-1-0-6:GAP-1055). The walk below finds those links.
// actionfacts.TreeWalkRoots says which folders a call walks and
// actionfacts.FollowsLinks which programs follow, by their own flags.

const (
	// maxLinkWalkEntries bounds the entries one call's walk reads, over every
	// folder, and maxLinkWalkDepth the depth below a root. Past either the
	// walk stops and the call is recorded as one whose links are unproven
	// (UnprovenLinkNote): the managed and strict tiers refuse it, the others
	// allow it with an alert (skillLinksUnprovenDecision).
	maxLinkWalkEntries = 50000
	maxLinkWalkDepth   = 64
	// maxGlobMatches bounds the entries one glob or brace word may match.
	maxGlobMatches = 1024
	maxBraceForms  = 256
)

// mayFollowLinks is a cheap test that a command text names a program of the
// FollowsLinks table, so a call that names none is not analyzed for it.
func mayFollowLinks(text string) bool {
	lower := strings.ToLower(text)
	for _, program := range []string{"grep", "rg", "tar", "cp", "rsync", "zip", "find"} {
		if strings.Contains(lower, program) {
			return true
		}
	}
	return false
}

// linkFollowingRoots lists the folders the command fields of a call walk
// with links followed.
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

// linkTree lists the skill folders the links of the tree under root lead into,
// as a search that follows links reaches them: every link met is read as the
// folder it leads to, and a link to a folder is walked in turn (a folder is
// walked once, so a loop of links ends). A link is judged like a named link
// (reached). It stops, and sets cut, at room folders; it stops at the entry and
// depth bounds and records the call as one whose links are unproven.
func (s *entryScan) linkTree(root string, room int) []FolderRef {
	type step struct {
		dir   string
		depth int
	}
	var refs []FolderRef
	visited := map[string]bool{}
	queue := []step{{dir: root}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		real := ResolveLinks(current.dir)
		if visited[real] {
			continue
		}
		visited[real] = true
		if current.depth > maxLinkWalkDepth {
			s.walkUnproven()
			continue
		}
		listed := s.entries(current.dir)
		if !listed.complete {
			s.walkUnproven()
		}
		for _, name := range listed.names {
			if s.walked++; s.walked > maxLinkWalkEntries {
				s.walkUnproven()
				return refs
			}
			path := filepath.Join(current.dir, name)
			info, err := fsLstat(path)
			if err != nil {
				continue
			}
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				found := s.reached(path)
				if len(found) > 0 {
					if len(refs)+len(found) > room {
						s.cut = true
						return refs
					}
					refs = append(refs, found...)
				}
				if target, err := fsStat(path); err == nil && target.IsDir() {
					queue = append(queue, step{path, current.depth + 1})
				}
			case info.IsDir():
				queue = append(queue, step{path, current.depth + 1})
			}
		}
	}
	return refs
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

// globFolders lists the skill folders the glob and brace words of a command
// line reach: a word such as lnk-h*, lnk-[h]eld, lnk-{held,ok} or */SKILL.md
// names the entries the shell expands it to, as the literal name of one does.
// A word is read as typed (quotes taken out): a quoted word the shell does not
// expand is read as if it did, so no spelling hides an entry.
func (s *entryScan) globFolders(line, cwd string, room int) []FolderRef {
	var refs []FolderRef
	seen := map[string]bool{}
	for _, word := range splitWords(line, true) {
		if !strings.ContainsAny(word, "*?[{") || strings.ContainsAny(word, "$`") || strings.HasPrefix(word, "-") {
			continue
		}
		forms := expandBraces(word, maxBraceForms)
		for _, form := range forms {
			if !strings.ContainsAny(form, "*?[") && len(forms) == 1 {
				continue
			}
			path := filepath.FromSlash(trimExtendedPrefix(strings.ReplaceAll(form, "\\", "/")))
			path = expandHome(path, s.home, s.account)
			if strings.HasPrefix(path, "~") {
				continue
			}
			path = placeIn(path, cwd)
			matches := []string{path}
			if strings.ContainsAny(form, "*?[") {
				matches = s.expandGlob(path)
			}
			for _, match := range matches {
				if seen[match] {
					continue
				}
				seen[match] = true
				found := s.reached(match)
				if len(refs)+len(found) > room {
					s.cut = true
					return refs
				}
				refs = append(refs, found...)
			}
		}
	}
	return refs
}

// expandGlob lists the entries an absolute glob path matches, one component
// at a time as the shell does (a link in a component is followed, a leading dot
// is matched only by a pattern that starts with one). It stops at
// maxGlobMatches.
func (s *entryScan) expandGlob(pattern string) []string {
	volume := filepath.VolumeName(pattern)
	rest := strings.TrimPrefix(pattern, volume)
	if !filepath.IsAbs(pattern) {
		return nil
	}
	current := []string{volume + string(filepath.Separator)}
	for _, part := range strings.Split(filepath.ToSlash(rest), "/") {
		if part == "" {
			continue
		}
		var next []string
		meta := strings.ContainsAny(part, "*?[")
		for _, dir := range current {
			if !meta {
				path := filepath.Join(dir, part)
				if _, err := fsLstat(path); err == nil {
					next = append(next, path)
				}
				continue
			}
			for _, name := range s.entries(dir).names {
				if strings.HasPrefix(name, ".") && !strings.HasPrefix(part, ".") {
					continue
				}
				if ok, err := filepath.Match(part, name); err == nil && ok {
					next = append(next, filepath.Join(dir, name))
					if len(next) >= maxGlobMatches {
						s.cut = true
						break
					}
				}
			}
		}
		current = next
		if len(current) == 0 {
			return nil
		}
	}
	return current
}

// expandBraces lists the forms of a word with {a,b} lists, as the shell does
// (nested lists, no ranges), at most limit forms.
func expandBraces(word string, limit int) []string {
	forms := []string{word}
	for round := 0; round < 8; round++ {
		changed := false
		var next []string
		for _, form := range forms {
			open, closing := braceList(form)
			if open < 0 {
				next = append(next, form)
				continue
			}
			changed = true
			for _, alt := range splitBraceAlternatives(form[open+1 : closing]) {
				next = append(next, form[:open]+alt+form[closing+1:])
				if len(next) >= limit {
					break
				}
			}
		}
		forms = next
		if !changed || len(forms) >= limit {
			break
		}
	}
	return forms
}

// braceList finds the first {...} that holds a comma at its own level.
func braceList(form string) (open, closing int) {
	for i := 0; i < len(form); i++ {
		if form[i] != '{' {
			continue
		}
		depth, comma := 0, false
		for j := i; j < len(form); j++ {
			switch form[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					if comma {
						return i, j
					}
					j = len(form)
				}
			case ',':
				if depth == 1 {
					comma = true
				}
			}
		}
	}
	return -1, -1
}

func splitBraceAlternatives(body string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, body[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, body[start:])
}
