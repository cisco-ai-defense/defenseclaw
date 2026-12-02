// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"os"
	"path/filepath"
	"testing"
)

// A parent with an incidental "skill" substring is not a skill root. The
// quick link path must keep the same component rule as skillFolderRefsIn.
func TestQuickSkillNameCheckMatchesFolderPathParts(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: filepath.FromSlash("/tmp/TestSkillHook/docs"), want: false},
		{path: filepath.FromSlash("/tmp/skillbox/docs"), want: false},
		{path: filepath.FromSlash("/tmp/skills"), want: true},
		{path: filepath.FromSlash("/tmp/ſkillſ/held"), want: true},
	} {
		if got := mayNameSkillFolder(tc.path); got != tc.want {
			t.Errorf("mayNameSkillFolder(%q)=%t, want %t", tc.path, got, tc.want)
		}
	}
}

func TestQuickLinkTargetReusesCheckedOrdinaryDirectory(t *testing.T) {
	home, root, _ := skillTree(t)
	proj := filepath.Join(home, "proj")
	docs := filepath.Join(home, "docs")
	for _, dir := range []string{proj, docs} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first, second := filepath.Join(proj, "first"), filepath.Join(proj, "second")
	linkOrSkip(t, docs, first)
	linkOrSkip(t, docs, second)
	s := newEntryScan(home, "")
	s.realDirs[proj] = true
	refs, follow, real := s.linkReach(first, proj, []string{root})
	if len(refs) != 0 || !follow || real != docs || !s.realDirs[docs] {
		t.Fatalf("first ordinary link: refs=%v follow=%t real=%q anchor=%t", refs, follow, real, s.realDirs[docs])
	}
	target, isDir, quick := s.quickLinkTarget(second, proj, []string{root})
	if !quick || !isDir || target != docs {
		t.Errorf("second ordinary link did not use checked directory: target=%q isDir=%t quick=%t", target, isDir, quick)
	}
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	ShareGate = func(path string) bool { return path != docs }
	if _, _, quick := s.quickLinkTarget(second, proj, []string{root}); quick {
		t.Error("quick path reused a cached directory after its share stopped answering")
	}
}

func TestQuickLinkTargetRechecksRetargetedDirectoryIdentity(t *testing.T) {
	home, root, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	ordinary := filepath.Join(home, "ordinary")
	for _, dir := range []string{proj, ordinary} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first, second := filepath.Join(proj, "first"), filepath.Join(proj, "second")
	linkOrSkip(t, ordinary, first)
	linkOrSkip(t, filepath.Join(ordinary, "held"), second)
	s := newEntryScan(home, "")
	s.realDirs[proj] = true
	if refs, follow, real := s.linkReach(first, proj, []string{root}); len(refs) != 0 || !follow || real != ordinary {
		t.Fatalf("first link did not establish ordinary target: refs=%v follow=%t real=%q", refs, follow, real)
	}
	if err := os.Rename(ordinary, ordinary+"-old"); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, root, ordinary)
	refs, _, _ := s.linkReach(second, proj, []string{root})
	if !reachesDir(t, "cat second/SKILL.md", refs, held) {
		t.Errorf("retargeted ordinary directory hid the held skill: %v", refs)
	}
}

func TestQuickLinkTargetChecksTheResolvedShareAndEveryRestPart(t *testing.T) {
	home, root, _ := skillTree(t)
	proj := filepath.Join(home, "proj")
	sub := filepath.Join(proj, "sub")
	plain := filepath.Join(proj, "plain")
	deep := filepath.Join(proj, "deep", "child")
	for _, dir := range []string{sub, plain, deep} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkOrSkip(t, "../plain", filepath.Join(sub, "plain-link"))
	linkOrSkip(t, "../deep/child", filepath.Join(sub, "deep-link"))

	newScan := func() *entryScan {
		s := newEntryScan(home, "")
		s.realDirs[proj] = true
		s.realDirs[sub] = true
		s.realDirs[plain] = true
		return s
	}
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	ShareGate = nil
	if _, _, ok := newScan().quickLinkTarget(filepath.Join(sub, "plain-link"), sub, []string{root}); !ok {
		t.Fatal("baseline plain link did not take the quick path")
	}
	ShareGate = func(path string) bool { return path != plain }
	if _, follow, _ := newScan().linkReach(filepath.Join(sub, "plain-link"), sub, []string{root}); follow {
		t.Error("a resolved target on an unanswered share was followed")
	}
	ShareGate = func(path string) bool { return path != filepath.Join(proj, "deep") }
	if _, _, ok := newScan().quickLinkTarget(filepath.Join(sub, "deep-link"), sub, []string{root}); ok {
		t.Error("a rest part on an unanswered share took the quick path")
	}
}

func TestQuickLinkTargetRejectsADeepRestPartLink(t *testing.T) {
	home, root, _ := skillTree(t)
	proj := filepath.Join(home, "proj")
	sub := filepath.Join(proj, "sub")
	outside := filepath.Join(home, "outside")
	for _, dir := range []string{sub, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkOrSkip(t, outside, filepath.Join(proj, "alias"))
	linkOrSkip(t, "../alias", filepath.Join(sub, "through"))
	s := newEntryScan(home, "")
	s.realDirs[proj] = true
	s.realDirs[sub] = true
	if _, _, ok := s.quickLinkTarget(filepath.Join(sub, "through"), sub, []string{root}); ok {
		t.Error("a deep rest-part link took the quick path")
	}
}
