// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// TestGAP2075GenericAgentHookCarriesTheSession pins the route clause of
// rel-1-0-10:GAP-2075 (F6, e452ff6630): the cross-call alias memo is keyed by
// connector, session and home, and only the Claude Code and Codex routes set
// the session of the judged call, so a connector on the generic agent hook
// route (inspectAgentHookToolCall; Kiro here) had no cross-call alias state
// at all. The route now carries the hook's verified session id into every
// trusted dispatch of the call; a call with no session id carries none (the
// twin), so the memo stays off for it as before.
func TestGAP2075GenericAgentHookCarriesTheSession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	prev := trustedDispatchRunHook
	t.Cleanup(func() { trustedDispatchRunHook = prev })
	api := gap0437Server(t, gap0437Packs[0], "kiro", "action")
	cases := []struct{ session, command string }{
		{"gap2075-generic-route-session", "ls -la gap2075-session-row"},
		{"", "ls -la gap2075-no-session-row"},
	}
	for _, tc := range cases {
		var mu sync.Mutex
		var sessions []string
		trustedDispatchRunHook = func(request trustedActionRequest) {
			mu.Lock()
			sessions = append(sessions, request.sessionID)
			mu.Unlock()
		}
		args, err := json.Marshal(map[string]string{"command": tc.command})
		if err != nil {
			t.Fatal(err)
		}
		verdict := api.inspectAgentHookToolCall(t.Context(), agentHookRequest{
			ConnectorName: "kiro", HookEventName: "preToolUse", ToolName: "execute_bash",
			ToolArgs: args, SessionID: tc.session, CWD: cwd,
		}, connector.HookProfile{}, true)
		trustedDispatchRunHook = prev
		if verdict == nil {
			t.Fatalf("session %q: no verdict", tc.session)
		}
		if len(sessions) == 0 {
			t.Fatalf("session %q: no trusted dispatch was judged", tc.session)
		}
		for i, got := range sessions {
			if got != tc.session {
				t.Errorf("session %q: dispatch %d of %d judged with session %q, want the hook's session (the alias memo is keyed by it)",
					tc.session, i+1, len(sessions), got)
			}
		}
		t.Logf("session %q: %d dispatches, action %s", tc.session, len(sessions), verdict.Action)
	}
}
