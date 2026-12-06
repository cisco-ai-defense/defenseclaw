// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/managed/refusalpipe"
)

func hookEventWarningCodes(snap HookEventsSnapshot, t *testing.T) []string {
	t.Helper()
	health := hookEventHealthOf(t, snap)
	var r enterprisestatus.Result
	r.AddHookEventWarnings(health)
	r.AddCursorPromptHookWarning(health)
	codes := make([]string, 0, len(r.Warnings))
	for _, w := range r.Warnings {
		codes = append(codes, w.Code)
	}
	return codes
}

// A managed Windows host writes the refusal report of an unenrolled account
// (sent through the refusal pipe) as a connector-hook block row whose
// connector and event are labels the account chose. The gateway never
// answered that event: the report neither clears the gateway's own refusal
// of the same connector event nor counts as an answered Cursor prompt hook,
// so verify keeps connector_hook_events_refused and
// cursor_agent_prompt_hook_unavailable.
func TestUnenrolledRefusalReportIsNotAnAnsweredHookEvent(t *testing.T) {
	freshHookEvents(t, nil)
	fixture := newSidecarV8BootstrapFixture(t, 8, "")
	api := &APIServer{store: fixture.store, logger: fixture.logger}
	fixture.sidecar.setAPIServer(api)
	if bound, err := fixture.sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, fixture.raw); err != nil || !bound {
		t.Fatalf("bootstrap bound=%t error=%v", bound, err)
	}
	// The gateway's own contract refusal of a Copilot Local PreToolUse.
	api.recordConnectorHookRejection(context.Background(), "copilot", "PreToolUse", "harness_event_mismatch", 128)
	if snap := hookEvents.snapshot(); len(snap.Refused) != 1 {
		t.Fatalf("the gateway's refusal was not recorded: %+v", snap.Refused)
	}

	sid := "S-1-5-21-1111-2222-3333-1042"
	for _, report := range []refusalpipe.Report{
		{Connector: "copilot", Reason: refusalpipe.ReasonSIDUnregistered, Event: "PreToolUse", Tool: "bash"},
		{Connector: "cursor", Reason: refusalpipe.ReasonSIDUnregistered, Event: "beforeSubmitPrompt"},
	} {
		api.auditUnenrolledRefusal(context.Background(), unenrolledRefusalRow{SID: sid, Report: report, Attempts: 1})
	}
	// Both reports were written as connector-hook rows (the path ran).
	rows := map[string]bool{}
	for wait := time.Now().Add(5 * time.Second); len(rows) < 2 && time.Now().Before(wait); time.Sleep(10 * time.Millisecond) {
		events, err := fixture.store.ListEvents(50)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			extra, _ := event.Structured["extra"].(map[string]any)
			if event.Action == string(audit.ActionConnectorHook) && extra["refusal"] == "unenrolled_account" {
				rows[event.Connector+"/"+event.Target] = true
			}
		}
	}
	if !rows["copilot/PreToolUse"] || !rows["cursor/beforeSubmitPrompt"] {
		t.Fatalf("unenrolled refusal rows written: %v", rows)
	}

	snap := hookEvents.snapshot()
	if len(snap.Refused) != 1 || snap.Refused[0].Connector != "copilot" || snap.Refused[0].Event != "PreToolUse" {
		t.Errorf("an unenrolled account's report cleared the gateway's refusal: refused = %+v", snap.Refused)
	}
	if len(snap.Answered) != 0 {
		t.Errorf("an unenrolled account's report counts as an answered event: answered = %+v", snap.Answered)
	}
	codes := hookEventWarningCodes(snap, t)
	if !slices.Contains(codes, enterprisestatus.CodeConnectorHookEventsRefused) ||
		!slices.Contains(codes, enterprisestatus.CodeCursorPromptHookUnavailable) {
		t.Errorf("verify findings after the reports = %v, want both", codes)
	}
}

// The twin: an event the gateway itself answered (a call that passed the hook
// contract and got its verdict) clears the refusal of the same connector
// event and shows the Cursor prompt hook; a refusal seen again after the
// answer is reported again.
func TestGatewayAnsweredHookEventClearsItsRefusal(t *testing.T) {
	freshHookEvents(t, nil)
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = managed.ProfileStandalone
	cfg.Guardrail.Mode = "observe"
	cfg.Guardrail.Connector = "copilot"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.store, api.logger = store, logger
	copilot := http.HandlerFunc(api.handleAgentHook("copilot"))
	postLocal := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/copilot/hook", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-DefenseClaw-Copilot-Event", "PreToolUse")
		req.Header.Set(connector.HookDialectHeader, connector.CopilotHookSurfaceVSCodeLocal)
		w := httptest.NewRecorder()
		copilot.ServeHTTP(w, req)
		return w.Code
	}
	cliBody := `{"sessionId":"s1","timestamp":1796230137479,"cwd":"/home/u/w","toolName":"bash","toolArgs":{"command":"echo hi"}}`
	localBody := `{"timestamp":"2026-09-30T00:00:00Z","hook_event_name":"PreToolUse","session_id":"s1",` +
		`"tool_name":"run_in_terminal","tool_use_id":"t1","tool_input":{"command":"echo hi","explanation":"x","isBackground":false}}`

	if code := postLocal(cliBody); code != http.StatusBadRequest {
		t.Fatalf("CLI body on the Local surface: status %d, want 400", code)
	}
	if snap := hookEvents.snapshot(); len(snap.Refused) != 1 {
		t.Fatalf("refused = %+v", snap.Refused)
	}
	if code := postLocal(localBody); code != http.StatusOK {
		t.Fatalf("well-formed Local PreToolUse: status %d, want 200", code)
	}
	snap := hookEvents.snapshot()
	if len(snap.Refused) != 0 || !slices.Contains(snap.Answered["copilot"], "PreToolUse") {
		t.Fatalf("after the answered PreToolUse: refused = %+v answered = %+v", snap.Refused, snap.Answered)
	}

	cursor := http.HandlerFunc(api.handleAgentHook("cursor"))
	w := httptest.NewRecorder()
	cursor.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/cursor/hook", strings.NewReader(
		`{"hook_event_name":"beforeSubmitPrompt","conversation_id":"c1","generation_id":"g1","prompt":"list the files"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("cursor beforeSubmitPrompt: status %d body %s", w.Code, w.Body.String())
	}
	if codes := hookEventWarningCodes(hookEvents.snapshot(), t); len(codes) != 0 {
		t.Fatalf("verify findings after the gateway answered both events = %v, want none", codes)
	}

	if code := postLocal(cliBody); code != http.StatusBadRequest {
		t.Fatalf("CLI body again: status %d, want 400", code)
	}
	codes := hookEventWarningCodes(hookEvents.snapshot(), t)
	if !slices.Contains(codes, enterprisestatus.CodeConnectorHookEventsRefused) ||
		slices.Contains(codes, enterprisestatus.CodeCursorPromptHookUnavailable) {
		t.Fatalf("verify findings after a new refusal = %v, want only the refusal", codes)
	}
}
