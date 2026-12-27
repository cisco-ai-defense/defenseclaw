// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// steeringSandboxCall is Claude Code's answer to a Bash call in a sandbox.
// mode is its permission mode, "" for a hook that names none.
func steeringSandboxCall(t *testing.T, steering bool, event, mode, command string) claudeCodeHookResponse {
	t.Helper()
	var obs sandboxObserver
	f := newSandboxIngressFixture(t, obs.observe)
	f.api.scannerCfg.Guardrail.Rules.SteeringEnabled = &steering
	f.api.scannerCfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"}
	generation := steeringGeneration(t, f.api.scannerCfg, "claudecode")
	f.api.SetGenerationSource(func() *Generation { return generation })
	payload := map[string]any{"hook_event_name": event, "session_id": "sess-steer", "tool_name": "Bash",
		"tool_input": map[string]any{"command": command}, "cwd": "/work/app"}
	if mode != "" {
		payload["permission_mode"] = mode
	}
	body, _ := json.Marshal(payload)
	rec := f.do(t, http.MethodPost, "/api/v1/claude-code/hook", f.claudeTok, string(body))
	var resp claudeCodeHookResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Action != "block" {
		t.Fatalf("answer %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	resp.EvaluationID = ""
	return resp
}

// A sandbox's block of a permission request keeps the sentence its parsers
// read, then says what a PreToolUse block does.
func TestSandboxPermissionRequestBlockCarriesSteering(t *testing.T) {
	steeringTestHome(t)
	entry := builtinSteeringEntry(t, "STEER-RECURSIVE-DELETE")
	message := func(enabled bool) string {
		t.Helper()
		resp := steeringSandboxCall(t, enabled, "PermissionRequest", "", steeringDeleteCommand)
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

// A sandbox call that is blocked because Claude Code cannot ask keeps its
// answer.
func TestSandboxConfirmWithoutAnAskKeepsItsAnswer(t *testing.T) {
	steeringTestHome(t)
	on := steeringSandboxCall(t, true, "PreToolUse", "bypassPermissions", steeringConfirmCommand)
	off := steeringSandboxCall(t, false, "PreToolUse", "bypassPermissions", steeringConfirmCommand)
	if off.RawAction != "confirm" {
		t.Fatalf("control: not a confirmation: %+v", off)
	}
	if !jsonEqual(t, on, off) {
		t.Fatalf("steering changed the sandbox answer:\n%+v\n%+v", on, off)
	}
}
