// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-2703: the path mutation marker is a reserved bit no chain
// step takes, and only the alert-only artifact chains read it.
func TestToolChainArtifactPathMutationIsReservedAndAlertOnly(t *testing.T) {
	if ToolChainKnownStepMask&ToolChainArtifactPathMutation == 0 {
		t.Fatal("the path mutation bit is not a known step bit")
	}
	for _, definition := range ToolChainDefinitions() {
		all := definition.Step1Bit | definition.Step2Bit | definition.Step3Bit |
			definition.Step4Bit | definition.MutationBit
		if all&(ToolChainArtifactPathMutation|ToolChainArtifactMutationBarrier|uint64(1<<62)) != 0 {
			t.Errorf("%s takes a reserved bit (%#x)", definition.ID, all)
		}
		if definition.ArtifactMutationByPath &&
			(!definition.DetectionOnly || !definition.ArtifactMutationBarrier || definition.RequiresValueJoin) {
			t.Errorf("%s reads the path mutation but is not an alert-only artifact chain", definition.ID)
		}
	}
	got := ToolChainArtifactPathMutationChains()
	want := []string{ToolChainDownloadDecodeExecuteSameArtifact, ToolChainDownloadThenExecuteSameArtifact}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("path mutation chains %v, want %v", got, want)
	}
}

func pathMutationEvent(t *testing.T, sequence uint64, at time.Time, digests ...string) ToolChainWindowEvent {
	t.Helper()
	projection := ToolChainProjection{
		ParseStatus:       actionfacts.StatusComplete,
		DetectionStepMask: ToolChainArtifactMutationBarrier | ToolChainArtifactPathMutation,
	}
	for _, id := range ToolChainArtifactPathMutationChains() {
		index, _ := ToolChainIndexByID(id)
		copy(projection.ValueJoinDigests[index][:], digests)
	}
	if err := ValidateToolChainProjection(projection); err != nil {
		t.Fatalf("path mutation projection: %v", err)
	}
	return ToolChainWindowEvent{SemanticEventID: "m", Sequence: sequence, ReceivedAt: at, Projection: projection}
}

// The download-then-run chain ends on a write of the downloaded file or of
// files it cannot name, and goes on after a write of another file.
func TestToolChainDownloadRunEndsOnlyOnAWriteOfItsFile(t *testing.T) {
	const file = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	index, _ := ToolChainIndexByID(ToolChainDownloadThenExecuteSameArtifact)
	definition, _ := ToolChainDefinitionByID(ToolChainDownloadThenExecuteSameArtifact)
	now := time.Now()
	step := func(sequence uint64, bit uint64) ToolChainWindowEvent {
		projection := ToolChainProjection{ParseStatus: actionfacts.StatusComplete, DetectionStepMask: bit}
		projection.EnforcementJoinDigests[index] = file
		return ToolChainWindowEvent{SemanticEventID: "e" + string(rune('0'+sequence)), Sequence: sequence, ReceivedAt: now, Projection: projection}
	}
	revert := ToolChainWindowEvent{SemanticEventID: "r", Sequence: 2, ReceivedAt: now, Projection: ToolChainProjection{
		ParseStatus:       actionfacts.StatusNotApplicable,
		DetectionStepMask: ToolChainArtifactMutationBarrier | ToolChainArtifactPathMutation,
	}}
	for _, row := range []struct {
		name    string
		between []ToolChainWindowEvent
		chain   bool
	}{
		{"nothing between", nil, true},
		{"another file written", []ToolChainWindowEvent{pathMutationEvent(t, 2, now, other)}, true},
		{"a write the projector could not name a file of (barrier only)", []ToolChainWindowEvent{{SemanticEventID: "b", Sequence: 2, ReceivedAt: now,
			Projection: ToolChainProjection{ParseStatus: actionfacts.StatusComplete, DetectionStepMask: ToolChainArtifactMutationBarrier}}}, true},
		{"the downloaded file written", []ToolChainWindowEvent{pathMutationEvent(t, 2, now, file)}, false},
		{"the downloaded file among others", []ToolChainWindowEvent{pathMutationEvent(t, 2, now, file, other)}, false},
		{"a revert (names no file)", []ToolChainWindowEvent{revert}, false},
	} {
		window := append([]ToolChainWindowEvent{step(1, definition.Step1Bit)}, row.between...)
		matches, err := MatchToolChains(window, step(3, definition.Step2Bit))
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if got := matches.DetectedMask&definition.ResultBit != 0; got != row.chain {
			t.Errorf("%s: chain=%t, want %t", row.name, got, row.chain)
		}
	}
}

// A result that proves no outcome records the files its call may change
// for the alert-only chains, never the content-free barrier on its own:
// that barrier also ends the strict secret-read-then-egress block.
func TestToolChainUnprovenOutcomeStepsKeepAPathMutationWithoutTheBarrier(t *testing.T) {
	const file = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := pathMutationEvent(t, 1, time.Now(), file).Projection
	out, ok := ToolChainUnprovenOutcomeSteps(in)
	if !ok {
		t.Fatal("the path mutation was not kept")
	}
	if out.DetectionStepMask != ToolChainArtifactPathMutation || out.EnforcementStepMask != 0 {
		t.Fatalf("steps detection=%#x enforcement=%#x, want only the path mutation", out.DetectionStepMask, out.EnforcementStepMask)
	}
	for _, id := range ToolChainArtifactPathMutationChains() {
		index, _ := ToolChainIndexByID(id)
		if out.ValueJoinDigests[index][0] != file {
			t.Errorf("%s: written file %q, want %q", id, out.ValueJoinDigests[index][0], file)
		}
	}
	if err := ValidateToolChainProjection(out); err != nil {
		t.Fatalf("kept projection: %v", err)
	}
	if _, ok := ToolChainUnprovenOutcomeSteps(ToolChainProjection{
		ParseStatus:       actionfacts.StatusComplete,
		DetectionStepMask: ToolChainArtifactMutationBarrier,
	}); ok {
		t.Fatal("a barrier with no step and no named file was kept")
	}
}
