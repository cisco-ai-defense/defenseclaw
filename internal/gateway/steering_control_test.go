// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// An agent that runs `guardrail steer` to change what blocked agents are told
// gets the answer `guardrail suppress` gives it from the hook, in every pack;
// `steer list` is as harmless as `suppress list`.
func TestAnAgentChangingItsSteeringIsJudgedAsOneAddingASuppression(t *testing.T) {
	const rule = "tamper.defenseclaw_control_unproven"
	spellings := []string{"%s", "/usr/local/bin/%s", "sudo -u root env A=1 %s", "bash -c '%s'", "python3 -m %s", "cd /tmp && %s"}
	changes := []string{"suppress add CMD-X", "suppress add secret.aws",
		"steer add STEER-SUDO", "steer remove STEER-SUDO", "steer enable", "steer enable STEER-SUDO", "steer disable", "steer disable STEER-SUDO"}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "claudecode", "action")
		answer := func(command string) (string, string) {
			t.Helper()
			out := gap0437Hook(t, a, t.TempDir(), p.name, command)
			raw, _ := json.Marshal(out)
			action, _ := out["action"].(string)
			return action, string(raw)
		}
		warmDefenseClawControl(t, a.handleAgentHook("claudecode"), "/api/v1/claude-code/hook", map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "steer-warm-" + p.name, "cwd": t.TempDir(),
			"tool_name": "Bash", "tool_use_id": "tu-steer-warm-" + p.name, "tool_input": map[string]any{"command": "ls"},
		})
		want := bounded.Unknown(bounded.TierOf(p.pack)).String()
		for _, spelling := range spellings {
			for _, change := range changes {
				command := fmt.Sprintf(spelling, "defenseclaw guardrail "+change)
				if action, raw := answer(command); action != want || !strings.Contains(raw, rule) {
					t.Errorf("%s: %s: action %q, want %s by %s: %s", p.name, command, action, want, rule, raw)
				}
			}
			for _, group := range []string{"suppress", "steer"} {
				command := fmt.Sprintf(spelling, "defenseclaw guardrail "+group+" list")
				if _, raw := answer(command); strings.Contains(raw, "tamper.defenseclaw_control") {
					t.Errorf("%s: %s: a list is judged: %s", p.name, command, raw)
				}
			}
		}
	}
}
