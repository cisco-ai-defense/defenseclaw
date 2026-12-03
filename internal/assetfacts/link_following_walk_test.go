// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bashInput(command string) map[string]any { return map[string]any{"command": command} }

// reachesDir reports that refs reach dir, and only through an unmodeled
// construct: a link-following walk or a pattern word is never a named read.
func reachesDir(t *testing.T, command string, refs []FolderRef, dir string) bool {
	t.Helper()
	for _, ref := range refs {
		if ref.Dir == dir {
			if !ref.Unmodeled && !strings.Contains(command, "lnk-"+ref.Name) {
				t.Errorf("%q: %s reached as a named read, want unmodeled", command, dir)
			}
			return true
		}
	}
	return false
}

// rel-1-0-6:GAP-1055: a search that follows links reaches the skill folder a
// link anywhere in the walked tree leads to, at any depth, behind a link to an
// ordinary folder, and through a loop of links; a search that keeps links, or a
// folder with no such link, reaches none.
func TestLinkFollowingSearchReachesSkillFoldersBehindLinks(t *testing.T) {
	home, _, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	deep := filepath.Join(proj, "a", "b", "c")
	ext := filepath.Join(home, "ext")
	for _, dir := range []string{deep, ext, filepath.Join(home, "clean", "x"), filepath.Join(home, "plainext")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkOrSkip(t, held, filepath.Join(deep, "lnk"))
	linkOrSkip(t, held, filepath.Join(ext, "back"))
	linkOrSkip(t, ext, filepath.Join(proj, "via"))
	linkOrSkip(t, proj, filepath.Join(ext, "loop")) // ext -> proj -> via -> ext ...
	linkOrSkip(t, filepath.Join(home, "plainext"), filepath.Join(home, "clean", "x", "ordinary"))
	for _, c := range []struct {
		name, command, cwd string
		want               bool
	}{
		{"grep -R", "grep -R x .", proj, true},
		{"grep -R of the deep folder", "grep -R x a", proj, true},
		{"rg -L no operand", "rg -L x", proj, true},
		{"grep -R behind a link, in a loop", "grep -R x via", proj, true},
		{"grep -r keeps links", "grep -r x .", proj, false},
		{"rg keeps links", "rg x .", proj, false},
		{"grep -R of a clean tree", "grep -R x clean", home, false},
		// Spelled with forward slashes, as Git Bash takes a Windows path.
		{"grep -R of the ordinary folder", "grep -R x " + filepath.ToSlash(filepath.Join(home, "clean")), proj, false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, c.cwd)
		if got := reachesDir(t, c.command, refs, held); got != c.want {
			t.Errorf("%s: reaches the held folder = %t, want %t (refs %v)", c.name, got, c.want, refs)
		}
	}
}

func TestLinkFollowingSearchReachesUnicodeFoldedSkillFolder(t *testing.T) {
	home, err := os.MkdirTemp("", "fxc9")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(home, ".claude", "ſkills", "held")
	proj := filepath.Join(home, "proj")
	for _, dir := range []string{held, proj} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkOrSkip(t, held, filepath.Join(proj, "link"))
	refs := SkillFolderRefs("Bash", bashInput("grep -R hello ."), home, proj)
	if !reachesDir(t, "grep -R hello .", refs, held) {
		t.Errorf("Unicode-folded skill folder not reached: %v", refs)
	}
}

func TestHookWalkResultAvoidsASecondTreeWalk(t *testing.T) {
	home, root, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(proj, "q")
	linkOrSkip(t, held, link)
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	linkReads := 0
	ShareGate = func(path string) bool {
		if path == link {
			linkReads++
		}
		return true
	}
	input := bashInput("grep -R hello .")
	refs, cut, walked := SkillFolderRefsAndCutInWithWalkState("Bash", input, home, proj, "", -1, -1, false,
		func() []string { return []string{root} })
	if !walked || cut || !reachesDir(t, "grep -R hello .", refs, held) || linkReads == 0 {
		t.Fatalf("hook walk: walked=%t cut=%t refs=%v link reads=%d", walked, cut, refs, linkReads)
	}
	first := linkReads
	_, cut = SkillFolderRefsAndCutAfterHookWalks("Bash", input, home, proj, "", -1, -1, true)
	if cut || linkReads != first {
		t.Errorf("gateway replay read the same link: cut=%t reads=%d, first=%d", cut, linkReads, first)
	}
	SkillFolderRefsAndCut("Bash", input, home, proj, "", -1, -1, true)
	if linkReads <= first {
		t.Error("full gateway scan did not read the link; the reuse assertion is not meaningful")
	}
}

func TestHookPatternListingIsNotRepeatedByStrictGateway(t *testing.T) {
	home, root, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(proj, "lnk-held")
	linkOrSkip(t, held, link)
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	linkReads := 0
	ShareGate = func(path string) bool {
		if path == link {
			linkReads++
		}
		return true
	}
	input := bashInput("cat lnk-*")
	refs, cut, walked := SkillFolderRefsAndCutInWithWalkState("Bash", input, home, proj, "", -1, -1, false,
		func() []string { return []string{root} })
	if !walked || cut || !reachesDir(t, "cat lnk-*", refs, held) || linkReads == 0 {
		t.Fatalf("hook listing: walked=%t cut=%t refs=%v link reads=%d", walked, cut, refs, linkReads)
	}
	first := linkReads
	_, cut = SkillFolderRefsAndCutAfterHookWalks("Bash", input, home, proj, "", -1, -1, true)
	if cut || linkReads != first {
		t.Errorf("strict gateway repeated hook pattern listing: cut=%t reads=%d, first=%d", cut, linkReads, first)
	}
	SkillFolderRefsAndCut("Bash", input, home, proj, "", -1, -1, true)
	if linkReads <= first {
		t.Error("full gateway scan did not list the pattern link; the reuse assertion is not meaningful")
	}
}

// A glob or brace word reaches the entries it expands to, as the literal name
// of each does.
func TestGlobAndBraceWordsReachSkillFolderLinks(t *testing.T) {
	home, _, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(filepath.Join(proj, "plain"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, held, filepath.Join(proj, "lnk-held"))
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"cat lnk-h*/SKILL.md", true},
		{"cat lnk-[h]eld/SKILL.md", true},
		{"cat lnk-?eld/SKILL.md", true},
		{"cat */SKILL.md", true},
		{"cat lnk-{held,ok}/SKILL.md", true},
		{"cat {lnk-held,x}/SKILL.md", true},
		{"for d in lnk-*; do cat $d/SKILL.md; done", true},
		{"cat plain/*.md", false},
		{"cat lnk-x*/SKILL.md", false},
		{"cat {plain,other}/a.md", false},
		{"cat lnk-{a..g}eld/SKILL.md", false},
		{"cat lnk-{a..h}eld/SKILL.md", true},
		{"cat lnk-{x,{y,held}}/SKILL.md", true},
		{"cat lnk-{x,{y,z}}/SKILL.md", false},
		{"cat lnk-{held}/SKILL.md", false}, // one word is text, not a group
		{"cat lnk-[!h]eld/SKILL.md", false},
		{"cat lnk-[!x]eld/SKILL.md", true},
		{"cat notes.md", false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, proj)
		if got := reachesDir(t, c.command, refs, held); got != c.want {
			t.Errorf("%q: reaches the held folder = %t, want %t", c.command, got, c.want)
		}
	}
}

// A link to a skill root or a folder above it reaches every skill folder of
// that root; zip --symlinks and zip -y store links as links; a find -L whose
// names go to xargs reads what it finds.
func TestLinkFollowingReachThroughRootLinksAndPipes(t *testing.T) {
	home, root, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, root, filepath.Join(proj, "all-skills"))
	linkOrSkip(t, filepath.Join(home, ".claude"), filepath.Join(proj, "agent-config"))
	for _, c := range []struct {
		name, command string
		want          bool
	}{
		{"grep -R over a link to the skill root", "grep -R x all-skills", true},
		{"grep -R over the project", "grep -R x .", true},
		{"find -L piped to xargs", "find -L . -type f | xargs cat", true},
		{"zip -r follows", "zip -r " + filepath.Join(home, "o.zip") + " .", true},
		{"zip -r --symlinks keeps links", "zip -r --symlinks " + filepath.Join(home, "o.zip") + " .", false},
		{"zip -ry keeps links", "zip -ry " + filepath.Join(home, "o.zip") + " .", false},
		{"find -L names only", "find -L . -type f", false},
		{"find to xargs, no -L", "find . -type f | xargs cat", false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, proj)
		if got := reachesDir(t, c.command, refs, held); got != c.want {
			t.Errorf("%s: reaches the held folder = %t, want %t (refs %v)", c.name, got, c.want, refs)
		}
	}
}

// A glob that matches more entries than the named-folder room is not a cut
// (which refuses in every tier): its entries count against the walk bound of
// the call, and an ordinary folder with many entries reaches nothing.
func TestWideGlobIsNotACut(t *testing.T) {
	home, _, _ := skillTree(t)
	wide := filepath.Join(home, "wide")
	if err := os.MkdirAll(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxSkillFolderHits+200; i++ {
		if err := os.WriteFile(filepath.Join(wide, fmt.Sprintf("f%05d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prior, unproven := UnprovenLinkNote, 0
	t.Cleanup(func() { UnprovenLinkNote = prior })
	UnprovenLinkNote = func() { unproven++ }
	refs, cut := SkillFolderRefsAndCut("Bash", bashInput("cat *.txt"), home, wide, "", -1, -1, false)
	if cut || unproven != 0 || len(refs) != 0 {
		t.Errorf("a wide glob of ordinary files: cut=%t unproven=%d refs=%d, want none", cut, unproven, len(refs))
	}
}
