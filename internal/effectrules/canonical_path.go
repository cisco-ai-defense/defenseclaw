// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"os"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
)

// The canonical path steps of the one resolver (DET111 D3) that need the
// protected sets or the file system, so the pure extractor cannot take them.
// Each one turns a spelling of a protected file into the path the plain
// spelling places, so every spelling is graded as the plain one is
// (rel-1-0-10:GAP-2407, GAP-2410). Neither adds a grade of its own.

// caseCanonical gives a target on a case-insensitive POSIX file system
// (effects.Target.CaseFold: macOS by default) the spelling of the protected
// member, folder or tree it names in another case. APFS opens
// ~/.CLAUDE/settings.json as ~/.claude/settings.json, so it is that member.
// A Windows path folds in canon already; a case-sensitive target (Linux) is
// never changed.
func caseCanonical(e *effects.Effect, sets map[string]protectedSet, flavor effects.Flavor) {
	t := &e.Target
	if !t.CaseFold || flavor != effects.FlavorPOSIX {
		return
	}
	t.Path = caseFoldToSets(t.Path, sets)
	t.Lexical = caseFoldToSets(t.Lexical, sets)
	t.Physical = caseFoldToSets(t.Physical, sets)
}

// caseFoldToSets is p with its longest prefix that is a set member, folder or
// tree in another case spelled as the set spells it.
func caseFoldToSets(p string, sets map[string]protectedSet) string {
	if p == "" {
		return p
	}
	p = norm.NFC.String(p)
	best := ""
	bestLen := 0
	for _, set := range sets {
		for _, group := range [...][]string{set.files, set.dirs, set.trees} {
			for _, m := range group {
				mn := norm.NFC.String(m)
				if len(mn) > bestLen && len(p) >= len(mn) && strings.EqualFold(p[:len(mn)], mn) &&
					(len(p) == len(mn) || p[len(mn)] == '/') {
					best = m
					bestLen = len(mn)
				}
			}
		}
	}
	if best == "" {
		return p
	}
	return best + p[bestLen:]
}

// settleFolderLink places a Known target whose folder is reached through a
// link or a junction at the file it names: when the walk of the whole path
// lands on a protected member (or under a protected tree) and the last name
// is no link, every program that opens the name, or renames a file onto it,
// writes there, so the canonical path is the one the walk reached and it is
// graded exact (a folder link in the home to ~/.claude, a junction to
// .claude). A last name that is a link keeps DET111 ruling R2: a program may
// replace the link instead of writing through it, so it stays held. It reads
// nothing more for a target the walk does not land on a member: the last name
// is read only then. The other flavor's paths name no file here.
func settleFolderLink(e *effects.Effect, sets map[string]protectedSet, flavor effects.Flavor, rsv resolver,
	lstat func(string) (os.FileInfo, error)) {
	t := &e.Target
	if e.TargetState != effects.TargetStateKnown || t.Type != effects.TargetPath || t.Path == "" ||
		t.Glob != "" || t.Subtree || t.Physical != "" || (flavor == effects.FlavorWindows) != (hostGOOS == "windows") {
		return
	}
	if namedSetMember(t.Path, sets, flavor) {
		return
	}
	resolved, ok := rsv(t.Path)
	if !ok || resolved == "" || canon(resolved, flavor) == canon(t.Path, flavor) || !namedSetMember(resolved, sets, flavor) {
		return
	}
	if lstat == nil {
		lstat = fsres.Lstat
	}
	info, err := lstat(t.Path)
	switch {
	case err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0:
		return // the last name is a link (or a reparse point): ruling R2
	case err != nil && !os.IsNotExist(err):
		return // unread: the link walk keeps its own answer
	}
	t.Path = resolved
}

// namedSetMember reports a path that is an exact member of a named protected
// set or below one of its trees.
func namedSetMember(p string, sets map[string]protectedSet, flavor effects.Flavor) bool {
	for name, set := range sets {
		if name == SetOutsideHome {
			continue
		}
		if memberExact(p, set, flavor) || underTree(p, set, flavor) {
			return true
		}
	}
	return false
}
