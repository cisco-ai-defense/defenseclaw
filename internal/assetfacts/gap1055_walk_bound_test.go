// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// walkNotes records the notes the walks of one call give the hook call.
type walkNotes struct{ unproven, linked, unfinished int }

func recordWalkNotes(t *testing.T) *walkNotes {
	t.Helper()
	notes := &walkNotes{}
	priorUnproven, priorLimit := UnprovenLinkNote, WalkLimitNote
	t.Cleanup(func() { UnprovenLinkNote, WalkLimitNote = priorUnproven, priorLimit })
	UnprovenLinkNote = func() { notes.unproven++ }
	WalkLimitNote = func(linked bool) {
		if linked {
			notes.linked++
		} else {
			notes.unfinished++
		}
	}
	return notes
}

func (n *walkNotes) reset() { *n = walkNotes{} }

// plainTree makes folders of plain files under dir, count files in all.
func plainTree(t *testing.T, dir string, folders, perFolder int) {
	t.Helper()
	for i := 0; i < folders; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("d%03d", i))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < perFolder; j++ {
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%05d.txt", j)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// rel-1-0-6:GAP-1055 ruling: a walk or a glob listing that stops at its size
// bound (the 8,192 entries of a folder, the 50,000 entries of a call) before
// it met any link is not a call whose links are unproven: it is noted as a
// tree not read to the end. A walk that met a link and then stopped at its
// bound keeps the unproven note.
func TestWalkBoundWithNoLinkIsNotUnproven(t *testing.T) {
	home, _, held := skillTree(t)
	notes := recordWalkNotes(t)
	wide := filepath.Join(home, "w9k")
	plainTree(t, wide, 1, 9000)
	wide = filepath.Join(wide, "d000")
	big := filepath.Join(home, "big")
	plainTree(t, big, 60, 1000)
	twin := filepath.Join(home, "twin")
	deep := filepath.Join(twin, "a", "b", "c", "d")
	for _, dir := range []string{deep, filepath.Join(home, "docs")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkOrSkip(t, filepath.Join(home, "docs"), filepath.Join(twin, "early"))
	linkOrSkip(t, big, filepath.Join(twin, "tree"))
	linkOrSkip(t, held, filepath.Join(deep, "lnk-held"))
	for _, c := range []struct {
		name, cwd, command string
		linked             bool
	}{
		{"ls of a 9,000-file glob", home, "ls " + filepath.Base(filepath.Dir(wide)) + "/d000/*.txt", false},
		{"rm of a 9,000-file glob", wide, "rm -f *.txt", false},
		{"grep -R of a 9,000-file folder", wide, "grep -R hello .", false},
		{"grep -R of a 60,000-file tree", big, "grep -R hello .", false},
		{"zip -r of a 60,000-file tree", big, "zip -r ../o.zip .", false},
		{"grep -R that met a link before the bound", twin, "grep -R hello .", true},
		{"zip -r that met a link before the bound", twin, "zip -r ../o.zip .", true},
	} {
		notes.reset()
		refs, cut := SkillFolderRefsAndCut("Bash", bashInput(c.command), home, c.cwd, "", -1, -1, true)
		if cut || len(refs) != 0 {
			t.Errorf("%s: cut=%t refs=%v, want neither (the held link is past the bound)", c.name, cut, refs)
		}
		switch {
		case notes.unproven != 0:
			t.Errorf("%s: noted as a share or placement unproven %d times", c.name, notes.unproven)
		case c.linked && (notes.linked != 1 || notes.unfinished != 0):
			t.Errorf("%s: notes %+v, want the linked bound once", c.name, *notes)
		case !c.linked && (notes.linked != 0 || notes.unfinished != 1):
			t.Errorf("%s: notes %+v, want a tree not read to the end once and no unproven links", c.name, *notes)
		}
	}
	notes.reset()
	SkillFolderRefsAndCut("Bash", bashInput("grep -R hello ."), home, filepath.Join(home, "docs"), "", -1, -1, true)
	if *notes != (walkNotes{}) {
		t.Errorf("a small tree: notes %+v, want none", *notes)
	}
}

// A bound belongs to the listing or tree walk that hit it. An unrelated
// completed walk that saw ordinary links cannot turn a wide plain listing
// into a links-unproven result for the compound call.
func TestWalkBoundIsJudgedPerWalkInCompoundCall(t *testing.T) {
	home, _, _ := skillTree(t)
	notes := recordWalkNotes(t)
	nm := filepath.Join(home, "nm")
	plain := filepath.Join(home, "plain")
	big := filepath.Join(home, "big")
	for _, dir := range []string{nm, plain, big} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		linkOrSkip(t, plain, filepath.Join(nm, fmt.Sprintf("l%d", i)))
	}
	plainTree(t, big, 1, 9000)
	command := "grep -R hello nm && ls big/d000/*.txt"
	refs, cut := SkillFolderRefsAndCut("Bash", bashInput(command), home, home, "", -1, -1, true)
	if cut || len(refs) != 0 || notes.linked != 0 || notes.unfinished != 1 {
		t.Errorf("compound plain bound: cut=%t refs=%v notes=%+v, want unfinished only", cut, refs, *notes)
	}
}

// A brace sequence this does not expand exactly (a step, a range past the
// word bound, zero padding) may match any name: a doubt counts as a match.
func TestBraceSequenceInDoubtMatches(t *testing.T) {
	home, _, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, held, filepath.Join(proj, "lnk-5"))
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"cat lnk-{1..300}/SKILL.md", true},
		{"cat lnk-{1..9..2}/SKILL.md", true},
		{"cat lnk-{01..09}/SKILL.md", true},
		{"cat lnk-{1..9}/SKILL.md", true},
		{"cat lnk-{1..4}/SKILL.md", false},
		{"cat lnk-{6..9}/SKILL.md", false},
		{"cat lnk-{a,b}/SKILL.md", false},
	} {
		refs := SkillFolderRefs("Bash", bashInput(c.command), home, proj)
		if got := reachesDir(t, c.command, refs, held); got != c.want {
			t.Errorf("%q: reaches the held folder = %t, want %t", c.command, got, c.want)
		}
	}
	padded := filepath.Join(home, "padded")
	if err := os.MkdirAll(padded, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, held, filepath.Join(padded, "lnk-05"))
	refs := SkillFolderRefs("Bash", bashInput("cat lnk-{01..09}/SKILL.md"), home, padded)
	if !reachesDir(t, "cat lnk-{01..09}/SKILL.md", refs, held) {
		t.Error("the zero-padded brace word did not reach the padded link")
	}
}

// The standalone hook reports only folders directly in a skill root: with no
// entry in any of its roots, the walks do not run at all.
func TestHookWalksOnlyWhenARootHoldsAnEntry(t *testing.T) {
	home, root, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, held, filepath.Join(proj, "lnk-held"))
	empty := filepath.Join(home, "empty-root")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	refs, _ := SkillFolderRefsAndCutIn("Bash", bashInput("grep -R hello ."), home, proj, "", -1, -1, false, func() []string { return []string{root} })
	if !reachesDir(t, "grep -R hello .", refs, held) {
		t.Errorf("a root with skills: the walk did not reach the held folder (refs %v)", refs)
	}
	refs, _ = SkillFolderRefsAndCutIn("Bash", bashInput("grep -R hello ."), home, proj, "", -1, -1, false, func() []string { return []string{empty, filepath.Join(home, "missing")} })
	if len(refs) != 0 {
		t.Errorf("roots with no entry: refs %v, want the walk skipped", refs)
	}
}

// rel-1-0-6:GAP-1055 ruling (1.0.12): the walks of one call read at most
// maxLinkWalkReads links. A tree with more links before a link to a held
// skill folder stops there and is noted as a tree not read to the end (the
// strict and managed not-checked alert, never a block), not as a call whose
// links are unproven; with fewer links before it the walk still reaches the
// held folder.
func TestLinkReadBoundEndsTheWalkUnfinished(t *testing.T) {
	home, _, held := skillTree(t)
	notes := recordWalkNotes(t)
	plain := filepath.Join(home, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		links int
		want  bool
	}{
		{"below the link bound", maxLinkWalkReads - 500, true},
		{"past the link bound", maxLinkWalkReads + 100, false},
	} {
		tree := filepath.Join(home, fmt.Sprintf("t%d", c.links))
		// The walk reads every entry of a folder before the folders below
		// it, so the held link in tree/zz comes after every ordinary link.
		if err := os.MkdirAll(filepath.Join(tree, "zz"), 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < c.links; i++ {
			linkOrSkip(t, plain, filepath.Join(tree, fmt.Sprintf("l%05d", i)))
		}
		linkOrSkip(t, held, filepath.Join(tree, "zz", "lnk"))
		notes.reset()
		command := "grep -R x " + filepath.ToSlash(tree)
		refs, cut := SkillFolderRefsAndCut("Bash", bashInput(command), home, home, "", -1, -1, false)
		if cut {
			t.Errorf("%s: cut, want not cut", c.name)
		}
		if got := reachesDir(t, command, refs, held); got != c.want {
			t.Errorf("%s: reaches the held folder = %t, want %t (refs %v)", c.name, got, c.want, refs)
		}
		if c.want && (notes.unfinished != 0 || notes.linked != 0 || notes.unproven != 0) {
			t.Errorf("%s: notes %+v, want none", c.name, *notes)
		}
		if !c.want && (notes.unfinished != 1 || notes.linked != 0 || notes.unproven != 0) {
			t.Errorf("%s: notes %+v, want the tree noted as not read to the end only", c.name, *notes)
		}
	}
}
