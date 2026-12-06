// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisestatus

import (
	"strings"
	"testing"
)

func warningCodes(r *Result) []string {
	codes := []string{}
	for _, w := range r.Warnings {
		codes = append(codes, w.Code)
	}
	return codes
}

// verify names an agent build whose hook events the gateway refused, one
// warning per connector, with the events, reasons and a plain fix.
func TestHookEventWarningsNameRefusedEvents(t *testing.T) {
	var r Result
	r.AddHookEventWarnings(nil)
	r.AddHookEventWarnings(&HookEventHealth{})
	if len(r.Warnings) != 0 {
		t.Fatalf("no refusals: %+v", r.Warnings)
	}
	r.AddHookEventWarnings(&HookEventHealth{Refused: []HookEventRefusal{
		{Connector: "copilot", Event: "PreToolUse", Reason: "harness_event_mismatch", Count: 2, Last: "2026-12-02T16:48:57Z"},
		{Connector: "copilot", Event: "UserPromptSubmit", Reason: "harness_event_mismatch", Count: 1, Last: "2026-12-02T16:48:55Z"},
		{Connector: "codex", Event: "PreToolUse", Reason: "bound_event_mismatch", Count: 1, Last: "2026-12-02T16:50:00Z"},
	}})
	if got := warningCodes(&r); len(got) != 2 || got[0] != CodeConnectorHookEventsRefused || got[1] != CodeConnectorHookEventsRefused {
		t.Fatalf("codes = %v", got)
	}
	copilot := r.Warnings[1].Message
	for _, want := range []string{"refused 3 copilot hook event(s)", "PreToolUse: harness_event_mismatch x2",
		"UserPromptSubmit: harness_event_mismatch x1", "last at 2026-12-02T16:48:57Z", "blocked instead of checked",
		"Update the agent to a supported version", "clears once the gateway answers the same hook event",
		"24 hours after it was last seen"} {
		if !strings.Contains(copilot, want) {
			t.Errorf("copilot warning %q lacks %q", copilot, want)
		}
	}
	if !strings.Contains(r.Warnings[0].Message, "codex") {
		t.Errorf("first warning is not codex's: %q", r.Warnings[0].Message)
	}
}

// The Cursor prompt advisory stays only while the gateway has answered no
// Cursor beforeSubmitPrompt hook: newer Agent CLI builds send it.
func TestCursorPromptHookWarningOnlyWithoutAPromptHook(t *testing.T) {
	for _, tc := range []struct {
		name   string
		health *HookEventHealth
		want   bool
	}{
		{"no gateway answer", nil, true},
		{"no Cursor event yet", &HookEventHealth{Answered: map[string][]string{"copilot": {"PreToolUse"}}}, true},
		{"Cursor without a prompt hook", &HookEventHealth{Answered: map[string][]string{"cursor": {"beforeShellExecution", "stop"}}}, true},
		{"Cursor prompt hook answered", &HookEventHealth{Answered: map[string][]string{"cursor": {"beforeShellExecution", "beforeSubmitPrompt"}}}, false},
	} {
		var r Result
		r.AddCursorPromptHookWarning(tc.health)
		if got := len(r.Warnings) == 1 && r.Warnings[0].Code == CodeCursorPromptHookUnavailable; got != tc.want {
			t.Errorf("%s: warnings %+v, want warning=%v", tc.name, r.Warnings, tc.want)
		}
	}
}
