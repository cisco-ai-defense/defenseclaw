// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"fmt"
	"slices"
	"testing"
)

// composedSteering is the index of base under one steering layer per
// argument, widest scope first.
func composedSteering(t *testing.T, base *RulePack, layers ...[]SteeringEntry) *SteeringIndex {
	t.Helper()
	var customizations []Customization
	for _, layer := range layers {
		customizations = append(customizations, Customization{Steering: layer})
	}
	pack, err := Compose(base, nil, customizations...)
	if err != nil {
		t.Fatal(err)
	}
	return pack.SteeringIndex()
}

func wantSteeringIssues(t *testing.T, index *SteeringIndex, want ...string) {
	t.Helper()
	var got []string
	for _, issue := range index.Invalid {
		got = append(got, issue.String())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("reported %q, want %q", got, want)
	}
}

// Of an entry and an opt-out for one ID the later wins, within a scope and
// from a wider scope to a narrower one, and neither is reported. An entry
// that names no finding_pattern takes the one its ID last had.
func TestSteeringLaterOfAnEntryAndAnOptOutWins(t *testing.T) {
	base := loadBundledPack(t, "default")
	entry := SteeringEntry{ID: "OPS-DUP", FindingPattern: "CMD-RM-RF", Instead: "Ask the user which files to delete first."}
	reworded := SteeringEntry{ID: "OPS-DUP", Instead: "Move the files to the trash directory."}
	off := SteeringEntry{ID: "OPS-DUP"}
	builtin := base.SteeringIndex().Corrective([]string{"CMD-RM-RF"})[0]
	for _, tc := range []struct {
		name   string
		layers [][]SteeringEntry
		want   SteeringEntry
	}{
		{"entry, off", [][]SteeringEntry{{entry, off}}, builtin},
		{"off, entry", [][]SteeringEntry{{off, entry}}, entry},
		{"off, entry, off", [][]SteeringEntry{{off, entry, off}}, builtin},
		{"off, entry; narrower reworded", [][]SteeringEntry{{off, entry}, {reworded}}, reworded},
		{"off, entry; narrower off", [][]SteeringEntry{{off, entry}, {off}}, builtin},
		{"off, entry; narrower off; narrowest reworded", [][]SteeringEntry{{off, entry}, {off}, {reworded}}, reworded},
		{"off; narrower off, entry; narrowest reworded", [][]SteeringEntry{{off}, {off, entry}, {reworded}}, reworded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index := composedSteering(t, base, tc.layers...)
			wantSteeringIssues(t, index)
			if got := index.Corrective([]string{"CMD-RM-RF"}); len(got) != 1 || got[0].ID != tc.want.ID || got[0].Instead != tc.want.Instead {
				t.Fatalf("CMD-RM-RF steering = %+v, want %s: %q", got, tc.want.ID, tc.want.Instead)
			}
		})
	}
}

// An opt-out whose ID can name no entry is reported, not dropped in silence.
func TestSteeringOptOutWithAMalformedIDIsReported(t *testing.T) {
	index := composedSteering(t, loadBundledPack(t, "default"), []SteeringEntry{{ID: "steer-sudo"}})
	wantSteeringIssues(t, index, malformedSteeringID(0))
	if got := steeringIDs(index.Corrective([]string{"CMD-SUDO"})); !slices.Equal(got, []string{"STEER-SUDO"}) {
		t.Fatalf("CMD-SUDO steering = %v, want the built-in entry", got)
	}
}

func malformedSteeringID(position int) string {
	return fmt.Sprintf("steering_invalid entry %d: id must be 1 to 64 upper-case letters, digits, '_', '.' or '-', starting with a letter or digit", position)
}

// An entry without a usable ID is reported by its place in the list it was
// written in, whatever other scopes and earlier opt-outs add or take away.
func TestSteeringMalformedIDIsReportedByItsPlaceInItsOwnList(t *testing.T) {
	custom, err := LoadRulePack(customPackDir(t, `version: 1
steering:
  - id: STEER-CUSTOM-NOTE
    preventive: true
    instead: Keep every change inside the project folder you were given.
  - id: steer-custom
`))
	if err != nil {
		t.Fatal(err)
	}
	index := composedSteering(t, custom,
		[]SteeringEntry{{ID: "STEER-SUDO"}, {ID: "steer-wide"}},
		[]SteeringEntry{{ID: "STEER-SUDO"}, {ID: "STEER-ENV-FILE"}, {ID: "steer-narrow"}})
	wantSteeringIssues(t, index, malformedSteeringID(2), malformedSteeringID(1), malformedSteeringID(1))
}

// A narrower scope can reword an entry a wider scope turned off without
// naming its finding_pattern again; a preventive one also keeps its
// session-note line.
func TestSteeringNarrowerScopeTurnsAnEntryBackOn(t *testing.T) {
	const instead = "Ask the user to run the step that needs admin rights."
	base := loadBundledPack(t, "default")
	off := []SteeringEntry{{ID: "STEER-SUDO"}, {ID: "STEER-CREDENTIAL-FILE"}}
	index := composedSteering(t, base, off, []SteeringEntry{{ID: "STEER-SUDO", Instead: instead}, {ID: "STEER-CREDENTIAL-FILE", Instead: instead}})
	wantSteeringIssues(t, index)
	for ruleID, id := range map[string]string{"CMD-SUDO": "STEER-SUDO", "PATH-SSH-KEY": "STEER-CREDENTIAL-FILE"} {
		if got := index.Corrective([]string{ruleID}); len(got) != 1 || got[0].ID != id || got[0].Instead != instead {
			t.Errorf("%s steering = %+v, want %s with the narrower scope's text", ruleID, got, id)
		}
	}

	// The entry a wider scope added comes back as that scope wrote it.
	index = composedSteering(t, base,
		[]SteeringEntry{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: "Move the folder to the trash directory.", Preventive: true}},
		[]SteeringEntry{{ID: "OPS-DELETE"}},
		[]SteeringEntry{{ID: "OPS-DELETE", Instead: instead}})
	wantSteeringIssues(t, index)
	if got := index.Corrective([]string{"CMD-RM-RF"}); len(got) != 1 || got[0].ID != "OPS-DELETE" || got[0].Instead != instead {
		t.Errorf("CMD-RM-RF steering = %+v, want OPS-DELETE with the narrowest scope's text", got)
	}
	if !slices.Contains(index.SessionNoteIDs(), "OPS-DELETE") {
		t.Errorf("session note entries = %v, want OPS-DELETE back", index.SessionNoteIDs())
	}
}

// An opt-out that names no entry changes nothing, so it is reported. One
// for an entry that is already off, that a custom pack replaced, or that its
// own scope defined did what the operator asked, so it is not.
func TestSteeringOptOutThatNamesNoEntryIsReported(t *testing.T) {
	const instead = "Ask the user which files to delete first."
	custom, err := LoadRulePack(customPackDir(t, customSteeringFile))
	if err != nil {
		t.Fatal(err)
	}
	builtin := loadBundledPack(t, "default")
	added := []SteeringEntry{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: instead}}
	unmatched := func(id string) string {
		return "steering_invalid " + id + ": it has no instead, and no entry has this id to turn off"
	}
	for _, tc := range []struct {
		name   string
		base   *RulePack
		layers [][]SteeringEntry
		want   []string
	}{
		{"misspelled", builtin, [][]SteeringEntry{{{ID: "STEER-SUDDO"}}}, []string{unmatched("STEER-SUDDO")}},
		{"misspelled in two scopes", builtin, [][]SteeringEntry{{{ID: "STEER-SUDDO"}}, {{ID: "STEER-SUDDO"}}}, []string{unmatched("STEER-SUDDO")}},
		{"instead forgotten", builtin, [][]SteeringEntry{{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF"}}}, []string{unmatched("OPS-DELETE")}},
		{"built-in entry", builtin, [][]SteeringEntry{{{ID: "STEER-SUDO"}}}, nil},
		{"already off", builtin, [][]SteeringEntry{{{ID: "STEER-SUDO"}}, {{ID: "STEER-SUDO"}}}, nil},
		{"wider scope's entry, already off", builtin, [][]SteeringEntry{added, {{ID: "OPS-DELETE"}}, {{ID: "OPS-DELETE"}}}, nil},
		{"off in the scope that adds it, then again", builtin, [][]SteeringEntry{append(slices.Clone(added), SteeringEntry{ID: "OPS-DELETE"}), {{ID: "OPS-DELETE"}}}, nil},
		{"custom pack's entry", custom, [][]SteeringEntry{{{ID: "STEER-CUSTOM-DELETE"}}}, nil},
		{"built-in entry a custom pack replaced", custom, [][]SteeringEntry{{{ID: "STEER-SUDO"}}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantSteeringIssues(t, composedSteering(t, tc.base, tc.layers...), tc.want...)
		})
	}
}

// Packs of the same rules check a text once between them. One whose opt-in
// pack adds a rule checks it again.
func TestSteeringTextIsCheckedAgainWhereAnOptInPackAddsARule(t *testing.T) {
	base := loadBundledPack(t, "default")
	layer := Customization{Steering: []SteeringEntry{{ID: "OPS-ACME", FindingPattern: "CMD-SUDO", Instead: "Run acme-deploy and wait for its answer."}}}
	optIn := func(string) ([]ProtectionRuleFile, error) {
		return []ProtectionRuleFile{{Name: "acme.yaml", Data: []byte("version: 1\ncategory: command\nrules:\n" +
			"  - {id: ACME-DEPLOY, pattern: acme-deploy, title: Acme deploy, severity: HIGH, confidence: 0.9, tags: [acme]}\n")}}, nil
	}
	for _, tc := range []struct {
		protections []string
		want        []string
	}{{nil, nil}, {[]string{"acme"}, []string{"steering_invalid OPS-ACME: instead matches rule ACME-DEPLOY"}}, {nil, nil}} {
		layer.Protections = tc.protections
		pack, err := Compose(base, optIn, layer)
		if err != nil {
			t.Fatal(err)
		}
		wantSteeringIssues(t, pack.SteeringIndex(), tc.want...)
	}
}
