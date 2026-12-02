// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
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
