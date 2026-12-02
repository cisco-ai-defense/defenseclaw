// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-6:GAP-0581: every chain an unproven outcome may advance is
// alert-only in every posture, and its terminal step is judged at the
// proposal, so a call that may not have run can only start an alert.
func TestToolChainUnprovenOutcomeChainsAreAlertOnly(t *testing.T) {
	if len(toolChainUnprovenOutcomeChains) == 0 {
		t.Fatal("no chain admits an unproven outcome")
	}
	for _, id := range toolChainUnprovenOutcomeChains {
		definition, ok := ToolChainDefinitionByID(id)
		if !ok {
			t.Fatalf("%s is not in the catalog", id)
		}
		if !definition.DetectionOnly || definition.RequiresTerminalSuccess {
			t.Errorf("%s: DetectionOnly=%v RequiresTerminalSuccess=%v, want an alert-only chain judged at the proposal",
				id, definition.DetectionOnly, definition.RequiresTerminalSuccess)
		}
	}
}

// The unproven part of a proposal keeps the download step with its join
// identity and drops its enforcement step, a block-eligible start (the
// secret read) and a terminal step.
func TestToolChainUnprovenOutcomeStepsKeepOnlyAlertOnlyEarlierSteps(t *testing.T) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	download, _ := ToolChainStepMask(ToolChainDownloadThenExecuteSameArtifact, 1)
	run, _ := ToolChainStepMask(ToolChainDownloadThenExecuteSameArtifact, 2)
	read, _ := ToolChainStepMask(ToolChainSecretReadThenEgress, 1)
	downloadIndex, _ := ToolChainIndexByID(ToolChainDownloadThenExecuteSameArtifact)
	readIndex, _ := ToolChainIndexByID(ToolChainSecretReadThenEgress)
	in := ToolChainProjection{
		ParseStatus:         actionfacts.StatusComplete,
		DetectionStepMask:   download | run | read,
		EnforcementStepMask: download | run | read,
	}
	in.EnforcementJoinDigests[downloadIndex] = digest
	in.EnforcementJoinDigests[readIndex] = digest
	out, ok := ToolChainUnprovenOutcomeSteps(in)
	if !ok {
		t.Fatal("the download step was not kept")
	}
	if out.DetectionStepMask != download || out.EnforcementStepMask != 0 {
		t.Fatalf("steps detection=%#x enforcement=%#x, want detection=%#x enforcement=0",
			out.DetectionStepMask, out.EnforcementStepMask, download)
	}
	if out.EnforcementJoinDigests[downloadIndex] != digest || out.EnforcementJoinDigests[readIndex] != "" {
		t.Fatalf("join identities download=%q read=%q", out.EnforcementJoinDigests[downloadIndex], out.EnforcementJoinDigests[readIndex])
	}
	if out.ParseStatus != actionfacts.StatusComplete {
		t.Fatalf("parse status %v", out.ParseStatus)
	}
	if err := ValidateToolChainProjection(out); err != nil {
		t.Fatalf("invalid projection: %v", err)
	}
	if _, ok := ToolChainUnprovenOutcomeSteps(ToolChainProjection{
		ParseStatus: actionfacts.StatusComplete, DetectionStepMask: read | run, EnforcementStepMask: read | run,
	}); ok {
		t.Fatal("a proposal without an alert-only earlier step kept something")
	}
}
