// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package hookexec

import "testing"

func TestNativeOutputAgreesAcceptsEmergencyStopHaltContinueFalse(t *testing.T) {
	haltOut := `{"continue":false,"stopReason":"EMERGENCY_STOP (halt): cert-halt [es-1]"}`
	missingReason := `{"continue":false}`
	continueTrue := `{"continue":true,"stopReason":"EMERGENCY_STOP (halt): cert-halt [es-1]"}`

	cases := []struct {
		name  string
		sp    spec
		event string
	}{
		{"claudecode PreToolUse", spec{connector: "claudecode", style: styleClaudeCode}, "PreToolUse"},
		{"claudecode UserPromptSubmit", spec{connector: "claudecode", style: styleClaudeCode}, "UserPromptSubmit"},
		{"codex PreToolUse", spec{connector: "codex", style: styleCodex}, "PreToolUse"},
		{"codex UserPromptSubmit", spec{connector: "codex", style: styleCodex}, "UserPromptSubmit"},
		{"cursor beforeShellExecution", spec{connector: "cursor", style: styleHookEcho}, "beforeShellExecution"},
		{"copilot preToolUse", spec{connector: "copilot", style: styleHookEcho}, "preToolUse"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !nativeOutputAgrees(tc.sp, tc.event, "block", haltOut) {
				t.Fatalf("expected halt output %s to agree with action=block", haltOut)
			}
			if nativeOutputAgrees(tc.sp, tc.event, "block", missingReason) {
				t.Fatalf("expected %s without stopReason to be rejected", missingReason)
			}
			if nativeOutputAgrees(tc.sp, tc.event, "block", continueTrue) {
				t.Fatalf("expected %s with continue=true to be rejected", continueTrue)
			}
			if nativeOutputAgrees(tc.sp, tc.event, "confirm", haltOut) {
				t.Fatalf("expected halt output not to agree with action=confirm")
			}
		})
	}
}
