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

package connector

import (
	"reflect"
	"testing"
)

// Only Codex renders ModelContext, and only on a SessionStart that lets the
// session go on: as hookSpecificOutput.additionalContext, which the model
// reads, next to the systemMessage the person sees. Every other answer of
// every built-in profile is the same with and without it.
func TestHookRespondRendersModelContextOnlyOnCodexSessionStart(t *testing.T) {
	const note = "DefenseClaw policy for this session (the task itself is still allowed):\n- Delete only named project files."
	profiles := 0
	for _, conn := range newBuiltinConnectors() {
		provider, ok := conn.(HookProfileProvider)
		if !ok {
			continue
		}
		profile := provider.HookProfile(SetupOpts{APIAddr: "127.0.0.1:18970"})
		if profile.Respond == nil {
			continue
		}
		profiles++
		for _, event := range []string{"SessionStart", "sessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"} {
			for _, action := range []string{"allow", "alert", "block"} {
				in := HookRespondInput{
					Req:    HookProfileRequest{ConnectorName: profile.Name, HookEventName: event},
					Action: action, RawAction: action, Reason: "DefenseClaw flagged this call.",
					AdditionalContext: "DefenseClaw setup warning.", Caps: profile.Capabilities,
				}
				without := profile.Respond(in).Output
				in.ModelContext = note
				with := profile.Respond(in).Output
				if profile.Name == "codex" && event == "SessionStart" && action != "block" {
					want := map[string]interface{}{"hookEventName": "SessionStart", "additionalContext": note}
					if got := with["hookSpecificOutput"]; !reflect.DeepEqual(got, want) {
						t.Errorf("codex %s %s: hookSpecificOutput = %v, want %v", event, action, got, want)
					}
					delete(with, "hookSpecificOutput")
				}
				if !reflect.DeepEqual(with, without) {
					t.Errorf("%s %s %s: ModelContext changed the answer to %v, want %v", profile.Name, event, action, with, without)
				}
			}
		}
	}
	if profiles < 5 {
		t.Fatalf("only %d built-in profiles answer, want every hook connector", profiles)
	}
	want := map[string]interface{}{"hookSpecificOutput": map[string]interface{}{"hookEventName": "SessionStart", "additionalContext": note}}
	if got := CodexWithModelContext(codexOutputForProfile("SessionStart", "allow", "allow", "", ""), "SessionStart", note); !reflect.DeepEqual(got, want) {
		t.Fatalf("SessionStart with no other context = %v, want %v", got, want)
	}
}
