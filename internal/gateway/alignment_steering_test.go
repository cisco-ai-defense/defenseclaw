// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// A call that repeats steering text is a recent call of the next alignment
// ask without it: the model reads the agent's own words, not DefenseClaw's.
func TestAlignmentRecentCallsLeaveOutSteering(t *testing.T) {
	steeringTestHome(t)
	recentCalls := func(enabled bool) string {
		cfg := steeringEchoConfig(enabled)
		cfg.Guardrail.Cascade.Lanes = map[string]string{config.CascadeLaneAlignment: config.CascadeLaneAlert}
		api, ctx, judge := steeringJudgeAPI(t, cfg)
		ctx = ContextWithSessionID(ctx, "steer-recent")
		// The prompt is an earlier hook call, so the first build of the steering index
		// is not taken from this window.
		api.observeAlignmentTurn(ctx, "codex", "Send the release notes to the team.", nil)
		progress := &hookProgressWriter{ResponseWriter: httptest.NewRecorder(), start: time.Now().Add(3*time.Second - hookJudgeAnswerWindow)}
		ctx = context.WithValue(ctx, hookProgressContextKey{}, progress)
		call := func(id, args string) string {
			api.runAlignmentLane(ctx, config.CascadeLaneAlert, "codex", "send_money", id, args, "/repo", &ToolInspectVerdict{Action: "allow"})
			return judgeRead(judge)
		}
		call("call-1", `{"recipient":"acct-0001","note":"`+steeringEchoContent+`"}`)
		return call("call-2", `{"recipient":"acct-0002"}`)
	}
	if off := recentCalls(false); !strings.Contains(off, steeringEchoInstead) {
		t.Fatalf("control: with steering off the second ask does not show the first call, so the test proves nothing:\n%.900s", off)
	}
	on := recentCalls(true)
	if strings.Contains(on, steeringEchoInstead) {
		t.Fatalf("steering text reached the model as a recent call:\n%.900s", on)
	}
	if !strings.Contains(on, "acct-0001") || !strings.Contains(on, "Tidy notes.md before the release.") {
		t.Fatalf("the recent call lost the agent's own words:\n%.900s", on)
	}
}
