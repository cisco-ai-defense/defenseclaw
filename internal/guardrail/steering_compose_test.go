// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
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

// An entry without instead turns its ID off even when the same scope
// defined that ID before it.
func TestSteeringOptOutTurnsOffAnEarlierEntryOfItsLayer(t *testing.T) {
	index := composedSteering(t, loadBundledPack(t, "default"), []SteeringEntry{
		{ID: "OPS-DUP", FindingPattern: "CMD-RM-RF", Instead: "Ask the user which files to delete first."},
		{ID: "OPS-DUP"},
	})
	wantSteeringIssues(t, index)
	if got := steeringIDs(index.Corrective([]string{"CMD-RM-RF"})); !slices.Equal(got, []string{"STEER-RECURSIVE-DELETE"}) {
		t.Fatalf("CMD-RM-RF steering = %v, want the built-in entry: OPS-DUP is off", got)
	}
}

// An opt-out whose ID can name no entry is reported, not dropped in silence.
func TestSteeringOptOutWithAMalformedIDIsReported(t *testing.T) {
	index := composedSteering(t, loadBundledPack(t, "default"), []SteeringEntry{{ID: "steer-sudo"}})
	wantSteeringIssues(t, index, "steering_invalid entry 0: id must be 1 to 64 upper-case letters, digits, '_', '.' or '-', starting with a letter or digit")
	if got := steeringIDs(index.Corrective([]string{"CMD-SUDO"})); !slices.Equal(got, []string{"STEER-SUDO"}) {
		t.Fatalf("CMD-SUDO steering = %v, want the built-in entry", got)
	}
}

// A narrower scope can reword an entry a wider scope turned off without
// naming its finding_pattern again; the entry also keeps its session-note
// line.
func TestSteeringNarrowerScopeTurnsAnEntryBackOn(t *testing.T) {
	const instead = "Ask the user to run the step that needs admin rights."
	base := loadBundledPack(t, "default")
	off := []SteeringEntry{{ID: "STEER-SUDO"}, {ID: "STEER-ENV-FILE"}}
	index := composedSteering(t, base, off, []SteeringEntry{{ID: "STEER-SUDO", Instead: instead}, {ID: "STEER-ENV-FILE", Instead: instead}})
	wantSteeringIssues(t, index)
	for ruleID, id := range map[string]string{"CMD-SUDO": "STEER-SUDO", "PATH-ENV-FILE": "STEER-ENV-FILE"} {
		if got := index.Corrective([]string{ruleID}); len(got) != 1 || got[0].ID != id || got[0].Instead != instead {
			t.Errorf("%s steering = %+v, want %s with the narrower scope's text", ruleID, got, id)
		}
	}
	if !slices.Contains(index.SessionNoteIDs(), "STEER-ENV-FILE") {
		t.Errorf("session note entries = %v, want STEER-ENV-FILE back", index.SessionNoteIDs())
	}

	// The entry a wider scope added comes back as that scope wrote it.
	index = composedSteering(t, base,
		[]SteeringEntry{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: "Move the folder to the trash directory."}},
		[]SteeringEntry{{ID: "OPS-DELETE"}},
		[]SteeringEntry{{ID: "OPS-DELETE", Instead: instead}})
	wantSteeringIssues(t, index)
	if got := index.Corrective([]string{"CMD-RM-RF"}); len(got) != 1 || got[0].ID != "OPS-DELETE" || got[0].Instead != instead {
		t.Errorf("CMD-RM-RF steering = %+v, want OPS-DELETE with the narrowest scope's text", got)
	}
}
