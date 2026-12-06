// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// rel-1-0-6:GAP-1055: the hook reports a skill folder that a search following
// links reaches through a link in the tree it walks as unmodeled, never as a
// link the call names; a search that keeps links reports nothing.
func TestHookAssetFactsReportsUnmodeledLinkFollowingReach(t *testing.T) {
	f := newLinkReachFixture(t)
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"grep -R needle .", true},
		{"rg -L needle", true},
		{"cat lnk-h*/SKILL.md", true},
		{"grep -r needle .", false},
		{"rg needle .", false},
		{"cat notes.txt", false},
	} {
		facts := hookFactsOf(t, "claudecode", map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": f.proj,
			"tool_input": map[string]any{"command": c.command},
		})
		if got := slices.Contains(facts.SkillLinksUnmodeled, f.held); got != c.want {
			t.Errorf("%q: unmodeled reach of the held folder = %t, want %t (%+v)", c.command, got, c.want, facts)
		}
		if slices.Contains(facts.SkillLinks, f.held) {
			t.Errorf("%q: the held folder was reported as a named link", c.command)
		}
	}
}

func TestHookAssetFactsCarryEachWalkBoundCause(t *testing.T) {
	f := newLinkReachFixture(t)
	wide := filepath.Join(f.home, "wide")
	ordinary := filepath.Join(f.home, "ordinary")
	for _, dir := range []string{wide, ordinary} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 9000; i++ {
		if err := os.WriteFile(filepath.Join(wide, fmt.Sprintf("f%05d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (bool, bool, bool, string) {
		facts := hookFactsOf(t, "claudecode", map[string]any{
			"tool_name": "Bash", "cwd": wide, "tool_input": map[string]any{"command": "grep -R hello ."},
		})
		return facts.SkillWalkUnfinished, facts.SkillLinksUnproven, facts.SkillLinksWalkBound, facts.SkillWalksHome
	}
	unfinished, unproven, linked, home := read()
	if !unfinished || unproven || linked || home != f.home {
		t.Errorf("plain wide tree: unfinished=%t unproven=%t linked=%t home=%q", unfinished, unproven, linked, home)
	}
	if err := os.Symlink(ordinary, filepath.Join(wide, "a-link")); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	unfinished, unproven, linked, home = read()
	if unfinished || !unproven || !linked || home != f.home {
		t.Errorf("linked wide tree: unfinished=%t unproven=%t linked=%t home=%q", unfinished, unproven, linked, home)
	}
}
