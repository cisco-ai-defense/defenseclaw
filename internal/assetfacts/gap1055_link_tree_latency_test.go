// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// pnpmLikeTree makes a project laid out as pnpm lays out node_modules: every
// package in .pnpm/<name>@1/node_modules/<name>, and a link per dependency
// beside it (packages packages, links in all).
func pnpmLikeTree(t *testing.T, proj string, packages, links int) {
	t.Helper()
	store := filepath.Join(proj, "node_modules", ".pnpm")
	for i := 0; i < packages; i++ {
		pkg := filepath.Join(store, fmt.Sprintf("p%04d@1", i), "node_modules", fmt.Sprintf("p%04d", i))
		if err := os.MkdirAll(pkg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkg, "index.js"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for l := 0; l < links; l++ {
		owner, dep := l%packages, (l*7+3)%packages
		dir := filepath.Join(store, fmt.Sprintf("p%04d@1", owner), "node_modules")
		target := filepath.Join("..", "..", fmt.Sprintf("p%04d@1", dep), "node_modules", fmt.Sprintf("p%04d", dep))
		name := filepath.Join(dir, fmt.Sprintf("d%05d", l))
		if l < packages {
			name = filepath.Join(proj, "node_modules", fmt.Sprintf("p%04d", l))
			target = filepath.Join(".pnpm", fmt.Sprintf("p%04d@1", l), "node_modules", fmt.Sprintf("p%04d", l))
		}
		linkOrSkip(t, target, name)
	}
}

// rel-1-0-6:GAP-1055 latency: a link-following search of a tree of ordinary
// links (pnpm, 1,000 packages, 6,000 links), with a skill installed so the
// walks run, answers well inside the hook's 3.5 s answer time: the walk reads
// the first maxLinkWalkReads links, then stops and notes the tree as not read
// to the end. The bound is on the whole call and generous (the median of 5
// runs; 400 ms, about 2.5 times what a loaded gate box measures; on Windows,
// where each look at a link costs far more, 1.5 s, about 2.5 times what a
// Windows test host measures and below the 1.7 s the whole tree cost there
// before the link bound).
func TestLinkHeavyTreeWalkCostPerLink(t *testing.T) {
	if testing.Short() || raceBuild {
		t.Skip("a timing guard: not in -short or race builds")
	}
	// The hook sets ShareGate (hookpaths), so every link of a walk is asked
	// about as there; a local path answers.
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	ShareGate = func(string) bool { return true }
	home, _, _ := skillTree(t)
	notes := recordWalkNotes(t)
	proj := filepath.Join(home, "proj")
	const packages, links = 1000, 6000
	pnpmLikeTree(t, proj, packages, links)
	bound := 400 * time.Millisecond
	if runtime.GOOS == "windows" {
		bound = 1500 * time.Millisecond
	}
	for _, command := range []string{"grep -R hello .", "zip -r o.zip .", "grep -R hello node_modules"} {
		var runs []time.Duration
		for range 5 {
			start := time.Now()
			refs, cut := SkillFolderRefsAndCut("Bash", bashInput(command), home, proj, "", -1, -1, false)
			runs = append(runs, time.Since(start))
			if cut || len(refs) != 0 {
				t.Fatalf("%q: cut=%t refs=%v, want none in a tree of ordinary links", command, cut, refs)
			}
		}
		slices.Sort(runs)
		// The walk reads maxLinkWalkReads links of the tree, then stops.
		perLink := runs[2] / maxLinkWalkReads
		t.Logf("GAP1055LINKTREE %q median %v per link %v", command, runs[2], perLink)
		if runs[2] > bound {
			t.Errorf("%q: %v in the median of 5 runs, want at most %v", command, runs[2], bound)
		}
		// Past the link bound the tree is not read to the end; its links are
		// not unproven (rel-1-0-6:GAP-1055 ruling, 1.0.12).
		if notes.unfinished == 0 || notes.linked != 0 || notes.unproven != 0 {
			t.Errorf("%q: notes %+v, want the tree noted as not read to the end only", command, *notes)
		}
		notes.reset()
	}
}
