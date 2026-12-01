// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func bashInput(command string) map[string]any { return map[string]any{"command": command} }

func reachesDir(refs []FolderRef, dir string) bool {
	for _, ref := range refs {
		if ref.Dir == dir {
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
		{"grep -R of the ordinary folder", "grep -R x " + filepath.Join(home, "clean"), proj, false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, c.cwd)
		if got := reachesDir(refs, held); got != c.want {
			t.Errorf("%s: reaches the held folder = %t, want %t (refs %v)", c.name, got, c.want, refs)
		}
	}
}

// A walk past its entry bound stops and tells the hook call its links are
// unproven; a walk inside it does not.
func TestLinkFollowingWalkPastItsBoundIsUnproven(t *testing.T) {
	home, _, _ := skillTree(t)
	big := filepath.Join(home, "big")
	if err := os.MkdirAll(big, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxLinkWalkEntries/1000+2; i++ {
		dir := filepath.Join(big, fmt.Sprintf("d%03d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 1000; j++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", j)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	prior, unproven := UnprovenLinkNote, 0
	t.Cleanup(func() { UnprovenLinkNote = prior })
	UnprovenLinkNote = func() { unproven++ }
	SkillFolderRefs("Bash", bashInput("grep -R x ."), home, filepath.Join(home, ".claude"))
	if unproven != 0 {
		t.Errorf("a small tree was recorded as unproven")
	}
	SkillFolderRefs("Bash", bashInput("grep -R x ."), home, big)
	if unproven != 1 {
		t.Errorf("a tree past the bound: unproven noted %d times, want once", unproven)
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
		{"cat notes.md", false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, proj)
		if got := reachesDir(refs, held); got != c.want {
			t.Errorf("%q: reaches the held folder = %t, want %t", c.command, got, c.want)
		}
	}
}
