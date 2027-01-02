// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// A request that sees a published generation never checks a pack's steering
// itself: with steering on, the gateway has already used the pack's index and
// /health reports what it left out; with steering off, the index is unused.
func TestPublishedGenerationSteeringIsCheckedBeforeItGoesLive(t *testing.T) {
	steeringTestHome(t)
	previous, retired := currentGeneration(), retiredSteeringEchoes.Load()
	t.Cleanup(func() {
		liveGeneration.Store(previous)
		retiredSteeringEchoes.Store(retired)
		audit.SetPolicyStamp(nil)
		steeringInvalidReport.Store(nil)
	})
	bad := config.GuardrailSteeringEntry{ID: "OPS-BAD-REGEX", FindingPattern: "CMD-(", Instead: "Ask the user to run the privileged step."}
	type view struct {
		report     map[string][]string
		unreported int
	}
	for _, enabled := range []bool{true, false} {
		cfg := steeringTestConfig(&enabled, bad)
		g := &Generation{Config: cfg, RulePacks: steeringGeneration(t, cfg, "codex").RulePacks}
		pack := g.RulePacks["global"]
		steeringInvalidReport.Store(nil)
		live := make(chan view)
		ready := make(chan struct{})
		go func() {
			close(ready)
			for currentGeneration() != g {
				runtime.Gosched()
			}
			var v view
			if report := steeringInvalidReport.Load(); report != nil {
				v.report = *report
			}
			pack.SteeringIndex().ReportInvalid(func(guardrail.SteeringIssue) { v.unreported++ })
			live <- v
		}()
		<-ready
		(&Sidecar{}).publishGeneration(g)
		got := <-live
		if enabled && (len(got.report["global"]) != 1 || got.unreported != 0) {
			t.Fatalf("steering on, as the generation went live: /health steering_invalid = %v, %d left-out entries unreported", got.report, got.unreported)
		}
		if !enabled && got.unreported != 1 {
			t.Fatalf("steering off: the gateway checked the pack's steering (%d of 1 left-out entries unreported)", got.unreported)
		}
	}
}
