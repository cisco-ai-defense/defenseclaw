// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// Windows status and verify read the gateway's hook events: the Cursor
// prompt advisory goes once a Cursor prompt hook was answered, and refused
// hook events are named.
func TestWindowsHookEventAdvisories(t *testing.T) {
	codes := func(r *enterprisestatus.Result) map[string]int {
		out := map[string]int{}
		for _, w := range r.Warnings {
			out[w.Code]++
		}
		return out
	}
	var noGateway enterprisestatus.Result
	appendHookEventAdvisories(&noGateway, true, nil)
	if got := codes(&noGateway); got[enterprisestatus.CodeCursorPromptHookUnavailable] != 1 || len(got) != 1 {
		t.Fatalf("no gateway answer: %v", got)
	}
	var unreadable enterprisestatus.Result
	appendHookEventAdvisories(&unreadable, true, []byte(`{"hook_events":`))
	if got := codes(&unreadable); got[enterprisestatus.CodeCursorPromptHookUnavailable] != 1 || len(got) != 1 {
		t.Fatalf("unreadable health: %v", got)
	}
	var answered enterprisestatus.Result
	appendHookEventAdvisories(&answered, true, []byte(`{"hook_events":{"since":"2026-12-02T16:00:00Z",`+
		`"answered":{"cursor":["beforeShellExecution","beforeSubmitPrompt"]},`+
		`"refused":[{"connector":"copilot","event":"PreToolUse","reason":"harness_event_mismatch","count":4,"last":"2026-12-02T16:48:57Z"}]}}`))
	if got := codes(&answered); got[enterprisestatus.CodeCursorPromptHookUnavailable] != 0 || got[enterprisestatus.CodeConnectorHookEventsRefused] != 1 {
		t.Fatalf("Cursor prompt hook answered, Copilot events refused: %v", got)
	}
	var noCursor enterprisestatus.Result
	appendHookEventAdvisories(&noCursor, false, []byte(`{"hook_events":{"since":"x","answered":{},"refused":[]}}`))
	if len(noCursor.Warnings) != 0 {
		t.Fatalf("no Cursor target, no refusals: %+v", noCursor.Warnings)
	}
}
