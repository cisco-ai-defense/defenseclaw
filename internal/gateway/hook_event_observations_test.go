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
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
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
	h.noteAnswered("copilot", "PreToolUse") // before the refusals: does not clear them
	h.noteRefused("copilot", "PreToolUse", "harness_event_mismatch")
	h.noteRefused("copilot", "PreToolUse", "harness_event_mismatch")
	h.noteRefused("copilot", "UserPromptSubmit", "harness_event_mismatch")
	h.noteAnswered("cursor", "beforeSubmitPrompt")
	h.noteRefused("copilot", "unknown", "invalid_json")   // not a contract refusal
	h.noteRefused("copilot", "unknown", "body_too_large") // not a contract refusal
	snap := h.snapshot()
	if len(snap.Refused) != 2 || snap.Refused[0].Event != "PreToolUse" || snap.Refused[0].Count != 2 ||
		!snap.Refused[0].Last.Equal(at) || snap.Refused[1].Event != "UserPromptSubmit" {
		t.Fatalf("refused = %+v", snap.Refused)
	}
	if got := snap.Answered["cursor"]; len(got) != 1 || got[0] != "beforeSubmitPrompt" {
		t.Fatalf("answered = %+v", snap.Answered)
	}
	for i := 0; i < hookEventPerConnectorMax+10; i++ {
		h.noteAnswered("kiro", fmt.Sprintf("e%d", i))
		h.noteAnswered(fmt.Sprintf("c%d", i), "PreToolUse")
	}
	snap = h.snapshot()
	if len(snap.Answered["kiro"]) != hookEventPerConnectorMax || len(snap.Answered) > hookEventConnectorMax || snap.Dropped == 0 {
		t.Fatalf("bounds: kiro=%d connectors=%d dropped=%d", len(snap.Answered["kiro"]), len(snap.Answered), snap.Dropped)
	}
}

// A refusal names the agent build that sent it, so it stays only until that
// build is gone: once the gateway answers the same connector event (the
// updated agent, in a new session), verify run again no longer reports it,
// without a gateway restart. A Copilot Local event and the CLI event it maps
// to are one event. An answer to another event or connector clears nothing,
// and a refusal not seen again for 24 hours is no longer reported.
func TestRefusedHookEventClearsOnceTheEventIsAnswered(t *testing.T) {
	at := time.Date(2026, 12, 2, 16, 48, 57, 0, time.UTC)
	h := newHookEventRecord(func() time.Time { return at })
	h.noteRefused("copilot", "PreToolUse", "harness_event_mismatch")
	h.noteRefused("copilot", "PreToolUse", "bound_event_mismatch")
	h.noteRefused("copilot", "UserPromptSubmit", "harness_event_mismatch")
	h.noteRefused("codex", "PreToolUse", "bound_event_mismatch")
	h.noteAnswered("copilot", "SessionStart")  // another event
	h.noteAnswered("claudecode", "PreToolUse") // another connector
	if snap := h.snapshot(); len(snap.Refused) != 4 {
		t.Fatalf("an answer to another event or connector cleared a refusal: %+v", snap.Refused)
	}
	h.noteAnswered("copilot", "PreToolUse")
	snap := h.snapshot()
	if len(snap.Refused) != 2 || snap.Refused[0].Connector != "codex" || snap.Refused[1].Event != "UserPromptSubmit" {
		t.Fatalf("after the answered PreToolUse: %+v", snap.Refused)
	}
	h.noteAnswered("copilot", "userPromptSubmitted") // the CLI event of the Local UserPromptSubmit
	if snap := h.snapshot(); len(snap.Refused) != 1 || snap.Refused[0].Connector != "codex" {
		t.Fatalf("after the CLI's userPromptSubmitted: %+v", snap.Refused)
	}
	var r enterprisestatus.Result
	r.AddHookEventWarnings(hookEventHealthOf(t, h.snapshot()))
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0].Message, "codex") {
		t.Fatalf("verify after the copilot update: %+v", r.Warnings)
	}
	// A refusal seen again after its answer is reported again.
	h.noteRefused("copilot", "PreToolUse", "harness_event_mismatch")
	if snap := h.snapshot(); len(snap.Refused) != 2 {
		t.Fatalf("a new refusal after the answer: %+v", snap.Refused)
	}
	at = at.Add(24*time.Hour - time.Second)
	if snap := h.snapshot(); len(snap.Refused) != 2 {
		t.Fatalf("inside the window: %+v", snap.Refused)
	}
	at = at.Add(time.Second)
	if snap := h.snapshot(); len(snap.Refused) != 0 {
		t.Fatalf("24 hours after the last refusal: %+v", snap.Refused)
	}
	// Room freed by cleared refusals is reused.
	for i := 0; i < hookEventPerConnectorMax; i++ {
		h.noteRefused("kiro", fmt.Sprintf("e%d", i), "invalid_event")
		h.noteAnswered("kiro", fmt.Sprintf("e%d", i))
	}
	h.noteRefused("kiro", "PreToolUse", "harness_event_mismatch")
	if snap := h.snapshot(); len(snap.Refused) != 1 || snap.Dropped != 0 {
		t.Fatalf("cleared refusals still take room: %+v dropped=%d", snap.Refused, snap.Dropped)
	}
	// Event names are matched without case.
	h.noteAnswered("kiro", "pretooluse")
	if snap := h.snapshot(); len(snap.Refused) != 0 {
		t.Fatalf("an answer that differs only in case kept the refusal: %+v", snap.Refused)
	}
}

// The room a connector's refusals take is freed when the 24 hour window
// drops them, as when an answer clears them: a connector whose refusal keys
// filled the record has its next refusals recorded again once the window has
// passed.
func TestRefusedHookEventWindowFreesRefusalRoom(t *testing.T) {
	at := time.Date(2026, 12, 2, 16, 48, 57, 0, time.UTC)
	h := newHookEventRecord(func() time.Time { return at })
	for i := 0; i < hookEventPerConnectorMax; i++ {
		h.noteRefused("kiro", fmt.Sprintf("e%d", i), "invalid_event")
	}
	h.noteRefused("kiro", "PreToolUse", "harness_event_mismatch")
	if snap := h.snapshot(); len(snap.Refused) != hookEventPerConnectorMax || snap.Dropped != 1 {
		t.Fatalf("a full connector: %d refusals, dropped=%d", len(snap.Refused), snap.Dropped)
	}
	at = at.Add(hookEventRefusalWindow)
	if snap := h.snapshot(); len(snap.Refused) != 0 {
		t.Fatalf("24 hours later: %+v", snap.Refused)
	}
	for i := 0; i < hookEventPerConnectorMax; i++ {
		h.noteRefused("kiro", fmt.Sprintf("n%d", i), "invalid_event")
	}
	if snap := h.snapshot(); len(snap.Refused) != hookEventPerConnectorMax || snap.Dropped != 1 {
		t.Fatalf("refusals after the window: %d recorded, dropped=%d (the window kept their room)", len(snap.Refused), snap.Dropped)
	}
}

// hookEventHealthOf is the snapshot as status and verify decode it from
// /health.
func hookEventHealthOf(t *testing.T, snap HookEventsSnapshot) *enterprisestatus.HookEventHealth {
	t.Helper()
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var h enterprisestatus.HookEventHealth
	if err := json.Unmarshal(data, &h); err != nil {
		t.Fatal(err)
	}
	return &h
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
