// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookruntime

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// With its full hook unavailable, the launcher's own closed answer to the
// managed VS Code Local hook file denies in both harnesses that run the
// file: the Copilot CLI reads only a top-level permissionDecision (a
// captured 1.0.21 run executed the tool under a hookSpecificOutput-only
// deny) and VS Code reads only hookSpecificOutput.
func TestUnavailableLocalHookDeniesInBothHarnesses(t *testing.T) {
	args := []string{"hook", "--connector", "copilot", "--enterprise-managed", "--event", "PreToolUse", "--hook-surface", "vscode-local"}
	var stdout, stderr bytes.Buffer
	code := answerUnavailableDelegation(args, strings.NewReader(`{"sessionId":"s1","timestamp":1,"cwd":"C:\\w","toolName":"powershell","toolArgs":"{}"}`), &stdout, &stderr, "hook unavailable")
	var answer struct {
		Decision string `json:"permissionDecision"`
		Specific struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if code != 0 || json.Unmarshal(stdout.Bytes(), &answer) != nil || answer.Decision != "deny" || answer.Specific.Decision != "deny" {
		t.Fatalf("code=%d stdout=%q, want the deny in both shapes", code, stdout.String())
	}
}
