// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestLateHookJudgeDoesNotReadTheVerdictTheCallerMerges: a bounded hook
// judge runs on a goroutine of its own and can outlive the answer window.
// The hook then returns without its verdict, and the caller merges the other
// lanes into the verdict it passed in (mergeWithLaneVerdict). The judge was
// handed the rules that flagged the call by reading that same verdict on its
// own goroutine, so a caller merging right after a late return raced with it
// (rel-1-0-10:GAP-2665). The rules are now read before the judge starts. The
// answer window is already spent here, so every call starts its judge and
// returns at once; run under -race.
func TestLateHookJudgeDoesNotReadTheVerdictTheCallerMerges(t *testing.T) {
	provider := &escalationSlowJudge{
		mockLLMProvider: mockLLMProvider{response: &ChatResponse{Choices: []ChatChoice{{Message: &ChatMessage{Content: escalationJudgeCritical}}}}},
		delay:           5 * time.Second,
	}
	a := escalationHookServerWith(t, provider, "default", func(c *config.Config) { c.Guardrail.Judge.HookTimeout = 3 })
	content := `{"command":` + strconv.Quote(pythonWrapped("cat ~/.ssh/id_rsa")) + `}`
	ctx := ContextWithSessionID(context.WithValue(t.Context(), shellToolGateKey{}, time.Now().Add(-time.Second)), "s-late-judge-merge")
	for i := range 5 {
		current := &ToolInspectVerdict{
			Action: guardrailActionAlert, Severity: "HIGH", Findings: []string{"TEST-AMD-CRED-PATH"},
			DetailedFindings: []RuleFinding{{RuleID: "TEST-AMD-CRED-PATH", Title: "A credential store", Severity: "HIGH"}},
		}
		if v := a.runHookJudgeSingle(ctx, "tool_call", "prompt", "claudecode", content, "Bash", current); v != nil && v.Action == guardrailActionBlock {
			t.Fatalf("call %d: a judge past the answer window decided the call: %+v", i, v)
		}
		// What the caller does with a late judge's (empty) answer: merge the
		// other lanes into current.
		current = mergeWithLaneVerdict(current, &ScanVerdict{Action: guardrailActionAlert, Severity: "HIGH", Findings: []string{"late-lane"}}, "llm-judge:")
		if len(current.DetailedFindings) != 2 {
			t.Fatalf("call %d: merged findings %+v, want the rule and the lane finding", i, current.DetailedFindings)
		}
		waitHookJudgesIdle(t, a)
	}
}

// waitHookJudgesIdle waits until no hook judge of a holds a judge slot.
func waitHookJudgesIdle(t *testing.T, a *APIServer) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for len(a.hookJudgeSem) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d hook judges still running", len(a.hookJudgeSem))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
