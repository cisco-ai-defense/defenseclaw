// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"net/http"
	"testing"
)

// A sandbox's block of a permission request keeps the sentence its parsers
// read, then says what a PreToolUse block does.
func TestSandboxPermissionRequestBlockCarriesSteering(t *testing.T) {
	steeringTestHome(t)
	entry := builtinSteeringEntry(t, "STEER-RECURSIVE-DELETE")
	message := func(enabled bool) string {
		t.Helper()
		var obs sandboxObserver
		f := newSandboxIngressFixture(t, obs.observe)
		f.api.scannerCfg.Guardrail.Rules.SteeringEnabled = &enabled
		generation := steeringGeneration(t, f.api.scannerCfg, "claudecode")
		f.api.SetGenerationSource(func() *Generation { return generation })
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PermissionRequest", "session_id": "sess-steer", "tool_name": "Bash",
			"tool_input": map[string]any{"command": steeringDeleteCommand}, "cwd": "/work/app"})
		rec := f.do(t, http.MethodPost, "/api/v1/claude-code/hook", f.claudeTok, string(body))
		var resp claudeCodeHookResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Action != "block" {
			t.Fatalf("answer %d %s: %v", rec.Code, rec.Body.String(), err)
		}
		specific, _ := resp.ClaudeCodeOutput["hookSpecificOutput"].(map[string]interface{})
		decision, _ := specific["decision"].(map[string]interface{})
		text, _ := decision["message"].(string)
		return text
	}
	off := message(false)
	if want := off + " " + entry.Why + " " + steeringNoRetry + " " + entry.Instead; off == "" || message(true) != want {
		t.Fatalf("steered sandbox permission request\n got %q\nwant %q", message(true), want)
	}
}
