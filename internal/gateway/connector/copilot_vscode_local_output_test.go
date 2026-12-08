// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package connector

import "testing"

// The gateway's Local PreToolUse answer is read by two harnesses: VS Code
// reads hookSpecificOutput, and the Copilot CLI, which runs the same hook
// file, reads only the top-level permissionDecision. A block is a deny in
// both; a confirm asks in VS Code and denies in the CLI, which cannot ask.
// An allow writes nothing.
func TestCopilotVSCodeLocalPreToolUseAnswerCarriesBothDecisions(t *testing.T) {
	for action, nested := range map[string]string{"block": "deny", "confirm": "ask"} {
		out := CopilotVSCodeLocalHookOutput("PreToolUse", action, "marker", "")
		specific, _ := out["hookSpecificOutput"].(map[string]interface{})
		if out["permissionDecision"] != "deny" || out["permissionDecisionReason"] != "marker" {
			t.Errorf("%s: top-level decision %v (%v), want the CLI deny", action, out["permissionDecision"], out["permissionDecisionReason"])
		}
		if specific["hookEventName"] != "PreToolUse" || specific["permissionDecision"] != nested ||
			specific["permissionDecisionReason"] != "marker" {
			t.Errorf("%s: hookSpecificOutput %v, want %s for VS Code", action, specific, nested)
		}
	}
	if out := CopilotVSCodeLocalHookOutput("PreToolUse", "allow", "", ""); out != nil {
		t.Errorf("allow: %v, want no output", out)
	}
}
