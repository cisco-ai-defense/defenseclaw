// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// A step the client decides not to send is recorded as v1 records content its
// hook does not send: not submitted, and a no-content fail-open. A step past
// the body limit is recorded as v1 records AI Defense's 413 for it: submitted,
// and an unavailable fail-open. A step that was sent stays submitted whatever
// the response.
func TestAgentInspectSubmission_ManagedHook(t *testing.T) {
	bigArgs := json.RawMessage(`{"content":"` + strings.Repeat("<", aidToolCallMaxBytes) + `"}`)
	cases := []struct {
		name          string
		routeOn       bool
		server        *agentInspectServer
		call          aidToolCall
		wantSubmitted bool
		wantReason    string
		wantRequests  int
	}{
		{
			// Agent Inspect cannot type it, so v1 inspects its text.
			name: "v2 tool call with no tool name", routeOn: true, server: &agentInspectServer{v1Body: allowV1, v2Body: allowV2},
			call:          aidToolCall{Name: " ", Args: json.RawMessage(`{"command":"ls"}`)},
			wantSubmitted: true, wantRequests: 1,
		},
		{
			name: "v2 body past the limit", routeOn: true, server: &agentInspectServer{v2Body: allowV2},
			call:          aidToolCall{Name: "Write", Args: bigArgs},
			wantSubmitted: true, wantReason: aidFailOpenUnavailable,
		},
		{
			name: "v2 sent", routeOn: true, server: &agentInspectServer{v2Body: allowV2},
			call:          aidToolCall{Name: "Bash", Args: json.RawMessage(`{"command":"ls"}`)},
			wantSubmitted: true, wantRequests: 1,
		},
		{
			name: "v2 non-200", routeOn: true, server: &agentInspectServer{v2Status: http.StatusInternalServerError},
			call:          aidToolCall{Name: "Bash", Args: json.RawMessage(`{"command":"ls"}`)},
			wantSubmitted: true, wantReason: aidFailOpenUnavailable, wantRequests: 1,
		},
		{
			name: "v1 sent", server: &agentInspectServer{v1Body: allowV1},
			call:          aidToolCall{Name: "Bash", Args: json.RawMessage(`{"command":"ls"}`)},
			wantSubmitted: true, wantRequests: 1,
		},
		{
			name: "v1 no verdict", server: &agentInspectServer{v1Body: "not json"},
			call:          aidToolCall{Name: "Bash", Args: json.RawMessage(`{"command":"ls"}`)},
			wantSubmitted: true, wantReason: aidFailOpenUnavailable, wantRequests: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, tc.routeOn, testSurfaceID, agentIDResolved)
			s := tc.server
			a := managedHookServer(newAgentInspectTestClient(t, s))
			ctx := deferManagedAIDFailOpenAccounting(t.Context())
			ctx = withAgentInspectStep(ctx, agentToolCallStep(tc.call.Name, "", tc.call.Args, false))
			attemptsBefore := managedAIDInspectionAttemptCount()

			verdict := a.inspectManagedAIDOnlyCall(ctx, tc.call.Name, string(tc.call.Args), &tc.call)

			if verdict.aiDefenseSubmitted != tc.wantSubmitted {
				t.Errorf("aiDefenseSubmitted = %v, want %v", verdict.aiDefenseSubmitted, tc.wantSubmitted)
			}
			if verdict.managedAIDFailOpenReason != tc.wantReason {
				t.Errorf("fail-open reason = %q, want %q", verdict.managedAIDFailOpenReason, tc.wantReason)
			}
			// A no-content skip is not an inspection attempt; every other
			// case is one, whether or not it got a verdict.
			wantAttempts := uint64(1)
			if tc.wantReason == aidFailOpenNoContent {
				wantAttempts = 0
			}
			if got := managedAIDInspectionAttemptCount() - attemptsBefore; got != wantAttempts {
				t.Errorf("inspection attempts = %d, want %d", got, wantAttempts)
			}
			if got := len(s.seen()); got != tc.wantRequests {
				t.Errorf("requests = %d, want %d", got, tc.wantRequests)
			}
		})
	}
}

// A sendable step that cannot get a token is a submitted failure, as in v1,
// whichever endpoint it was going to: a tool call with no tool name goes to
// v1, so it is one too.
func TestAgentInspectSubmission_TokenFailure(t *testing.T) {
	cases := []struct {
		name          string
		call          aidToolCall
		wantSubmitted bool
		wantReason    string
	}{
		{"no tool name", aidToolCall{Name: " ", Args: json.RawMessage(`{"command":"ls"}`)}, true, aidFailOpenUnavailable},
		{"sendable", aidToolCall{Name: "Bash", Args: json.RawMessage(`{"command":"ls"}`)}, true, aidFailOpenUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			a := managedHookServer(newAgentInspectTestClient(t, s, ""))
			ctx := deferManagedAIDFailOpenAccounting(t.Context())
			ctx = withAgentInspectStep(ctx, agentToolCallStep(tc.call.Name, "", tc.call.Args, false))

			verdict := a.inspectManagedAIDOnlyCall(ctx, tc.call.Name, string(tc.call.Args), &tc.call)

			if verdict.aiDefenseSubmitted != tc.wantSubmitted {
				t.Errorf("aiDefenseSubmitted = %v, want %v", verdict.aiDefenseSubmitted, tc.wantSubmitted)
			}
			if verdict.managedAIDFailOpenReason != tc.wantReason {
				t.Errorf("fail-open reason = %q, want %q", verdict.managedAIDFailOpenReason, tc.wantReason)
			}
			if got := len(s.seen()); got != 0 {
				t.Errorf("requests = %d, want 0", got)
			}
		})
	}
}

// The content sites (tool policy and message lanes) read submitted from
// hookAIDInspectWithSubmission.
func TestAgentInspectSubmission_HookContent(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	a := managedHookServer(newAgentInspectTestClient(t, s))

	untyped := withAgentInspectStep(t.Context(), agentToolResultStep(context.Background(), "message", "", "out"))
	if v, submitted := a.hookAIDInspectWithSubmission(untyped, "message", "out"); !submitted || v == nil {
		t.Errorf("a tool result with no tool: verdict %+v, submitted %v; want v1's verdict", v, submitted)
	}
	if _, submitted := a.hookAIDInspectWithSubmission(t.Context(), "message", "hello"); !submitted {
		t.Error("a sent prompt was reported not submitted")
	}
	tooLarge := withAgentInspectStep(t.Context(), agentToolResultStep(context.Background(), "Read", "", strings.Repeat("<", aidToolCallMaxBytes)))
	if _, submitted := a.hookAIDInspectWithSubmission(tooLarge, "Read", "out"); !submitted {
		t.Error("a tool result past the body limit was reported not submitted")
	}
	seen := s.seen()
	if len(seen) != 2 || seen[0].path != "/api/v1/inspect/defense_claw" || seen[1].path != agentInspectURLPath {
		t.Errorf("requests = %+v, want the tool result on v1 and the prompt on Agent Inspect", seen)
	}
}

func TestAgentInspectSubmission_ProxyLaneFailOpenReason(t *testing.T) {
	cases := []struct {
		name         string
		server       *agentInspectServer
		answer       string
		wantReason   string
		wantRequests int
	}{
		{"model output with no content", &agentInspectServer{v2Body: allowV2}, " ", aidFailOpenNoContent, 0},
		{"non-200", &agentInspectServer{v2Status: http.StatusInternalServerError}, "answer", aidFailOpenUnavailable, 1},
		{"body past the limit", &agentInspectServer{v2Body: allowV2}, strings.Repeat("<", aidToolCallMaxBytes), aidFailOpenUnavailable, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := tc.server
			g := NewGuardrailInspector("both", nil, nil)
			g.SetManagedMode(true)
			g.SetCiscoInspector(newAgentInspectTestClient(t, s))
			var mu sync.Mutex
			var reasons []string
			g.SetManagedAIDFailOpenRecorder(func(_ context.Context, reason, _ string) {
				mu.Lock()
				reasons = append(reasons, reason)
				mu.Unlock()
			})
			ctx := withAgentInspectStep(t.Context(), agentInspectStep{hookPoint: agentHookPostModel, stepType: agentStepModelOutput})
			messages := []ChatMessage{{Role: "user", Content: "hi"}, {Role: "assistant", Content: tc.answer}}

			if v := g.inspectManagedAIDOnly(ctx, "completion", messages); v == nil || v.Action != "allow" {
				t.Fatalf("verdict = %+v, want a fail-open allow", v)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(reasons) != 1 || reasons[0] != tc.wantReason {
				t.Errorf("fail-open reasons = %v, want [%s]", reasons, tc.wantReason)
			}
			if got := len(s.seen()); got != tc.wantRequests {
				t.Errorf("requests = %d, want %d", got, tc.wantRequests)
			}
		})
	}
}
