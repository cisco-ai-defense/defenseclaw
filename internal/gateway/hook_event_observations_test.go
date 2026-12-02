// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func freshHookEvents(t *testing.T, now func() time.Time) *hookEventRecord {
	t.Helper()
	saved := hookEvents
	hookEvents = newHookEventRecord(now)
	t.Cleanup(func() { hookEvents = saved })
	return hookEvents
}

// The record keeps answered events and contract refusals, nothing else, and
// stays bounded.
func TestHookEventRecordCountsAnswersAndContractRefusals(t *testing.T) {
	at := time.Date(2026, 12, 2, 16, 48, 57, 0, time.UTC)
	h := newHookEventRecord(func() time.Time { return at })
	h.note("copilot", "PreToolUse", "rejected", "harness_event_mismatch")
	h.note("copilot", "PreToolUse", "rejected", "harness_event_mismatch")
	h.note("copilot", "UserPromptSubmit", "rejected", "harness_event_mismatch")
	h.note("copilot", "PreToolUse", "ok", "")
	h.note("cursor", "beforeSubmitPrompt", "ok", "")
	h.note("copilot", "unknown", "rejected", "invalid_json")   // not a contract refusal
	h.note("copilot", "unknown", "rejected", "body_too_large") // not a contract refusal
	h.note("copilot", "PreToolUse", "caller_gone", "")         // not an answer
	snap := h.snapshot()
	if len(snap.Refused) != 2 || snap.Refused[0].Event != "PreToolUse" || snap.Refused[0].Count != 2 ||
		!snap.Refused[0].Last.Equal(at) || snap.Refused[1].Event != "UserPromptSubmit" {
		t.Fatalf("refused = %+v", snap.Refused)
	}
	if got := snap.Answered["cursor"]; len(got) != 1 || got[0] != "beforeSubmitPrompt" {
		t.Fatalf("answered = %+v", snap.Answered)
	}
	for i := 0; i < hookEventPerConnectorMax+10; i++ {
		h.note("kiro", fmt.Sprintf("e%d", i), "ok", "")
		h.note(fmt.Sprintf("c%d", i), "PreToolUse", "ok", "")
	}
	snap = h.snapshot()
	if len(snap.Answered["kiro"]) != hookEventPerConnectorMax || len(snap.Answered) > hookEventConnectorMax || snap.Dropped == 0 {
		t.Fatalf("bounds: kiro=%d connectors=%d dropped=%d", len(snap.Answered["kiro"]), len(snap.Answered), snap.Dropped)
	}
}

// A Copilot CLI 1.0.20 body refused on the Local hook file reaches the
// managed /health as a named refusal; a well-formed Local call is an
// answered event. An ordinary account and a per-user gateway read neither.
func TestRefusedHookEventsAreInManagedHealth(t *testing.T) {
	freshHookEvents(t, nil)
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = managed.ProfileStandalone
	cfg.Guardrail.Mode = "observe"
	cfg.Guardrail.Connector = "copilot"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.store, api.logger = store, logger
	handler := http.HandlerFunc(api.handleAgentHook("copilot"))
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/copilot/hook", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-DefenseClaw-Copilot-Event", "PreToolUse")
		req.Header.Set(connector.HookDialectHeader, connector.CopilotHookSurfaceVSCodeLocal)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	cliBody := `{"sessionId":"s1","timestamp":1796230137479,"cwd":"/home/u/w","toolName":"bash","toolArgs":{"command":"echo hi"}}`
	if code := post(cliBody); code != http.StatusBadRequest {
		t.Fatalf("CLI body on the Local surface: status %d, want 400", code)
	}
	snap := hookEvents.snapshot()
	if len(snap.Refused) != 1 || snap.Refused[0].Connector != "copilot" || snap.Refused[0].Event != "PreToolUse" ||
		snap.Refused[0].Reason != "harness_event_mismatch" || snap.Refused[0].Count != 1 {
		t.Fatalf("refused = %+v", snap.Refused)
	}

	get := func(server *APIServer, ctx context.Context) map[string]json.RawMessage {
		w := httptest.NewRecorder()
		server.handleHealth(w, httptest.NewRequest(http.MethodGet, "/health", nil).WithContext(ctx))
		var body map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("health: %v: %s", err, w.Body.String())
		}
		return body
	}
	root := withManagedHookPeer(context.Background(), managedHookPeer{UID: 0})
	raw, ok := get(api, root)["hook_events"]
	var health HookEventsSnapshot
	if !ok || json.Unmarshal(raw, &health) != nil || len(health.Refused) != 1 || health.Refused[0].Reason != "harness_event_mismatch" {
		t.Fatalf("managed /health as root: hook_events %s", raw)
	}
	user := withManagedHookPeer(context.Background(), managedHookPeer{UID: 1004, Name: "hr-alice"})
	if _, ok := get(api, user)["hook_events"]; ok {
		t.Fatal("an ordinary account read the hook events in /health")
	}
	perUser := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, &config.Config{})
	if _, ok := get(perUser, context.Background())["hook_events"]; ok {
		t.Fatal("a per-user /health carries hook_events")
	}
}
