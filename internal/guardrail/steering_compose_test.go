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
