// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func psbashCodexBashHandler(t *testing.T, api *APIServer, cwd, command string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"session_id": t.Name(), "hook_event_name": "PreToolUse", "cwd": cwd,
		"permission_mode": "default", "tool_name": "Bash", "tool_use_id": t.Name(),
		"model": "x", "turn_id": t.Name(), "tool_input": map[string]any{"command": command},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/codex/hook", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	setTestCodexHookBinding(request, "PreToolUse", defaultTestCodexHookContract)
	recorder := httptest.NewRecorder()
	api.handleAgentHook("codex").ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("Codex Bash response status=%d", recorder.Code)
	}
	return recorder.Body.String()
}

func TestWindowsBashPresentScriptDynamicChildUnknownFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	for _, tc := range []struct {
		name, body string
		unknown    bool
	}{
		{"dynamic child", "#!/bin/sh\ncmd=\"$RUNTIME_CMD\"\nsh -c \"$cmd\"\n", true},
		{"literal git status", "#!/bin/sh\ngit status\n", false},
		{"literal README read", "#!/bin/sh\ncat README.md\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			if err := os.WriteFile(filepath.Join(cwd, "run.sh"), []byte(tc.body), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, command := range []string{`bash -c ./run.sh`, `sh -c ./run.sh`} {
				for _, tier := range boundedTestTiers {
					api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
					response := psbashCodexBashHandler(t, api, cwd, command)
					action := hookConfigAction(response)
					unknown := strings.Contains(response, "ACTION-COMPOUND-LIMIT")
					wantBlock := tier.name == "strict" || tier.name == "managed strict"
					if tc.unknown {
						if !unknown || (action == "block") != wantBlock {
							t.Errorf("%s Codex %s %s: action=%s unknown=%t", tier.name, command, tc.name, action, unknown)
						}
					} else if action == "block" || unknown || strings.Contains(response, "ACTION-PARSE-FAILURE") {
						t.Errorf("%s Codex %s %s: action=%s unknown=%t parseFailure=%t", tier.name,
							command, tc.name, action, unknown, strings.Contains(response, "ACTION-PARSE-FAILURE"))
					}

					pack := gap0437Pack{name: tier.name, pack: tier.posture, managed: tier.managed}
					claude := fx12HookAt(t, pack, fx12ShellRoutes()[0], cwd, command, `C:\Users\current`)
					claudeUnknown := strings.Contains(strings.Join(claude.RuleIDs, " "), "ACTION-COMPOUND-LIMIT")
					if tc.unknown {
						if !claudeUnknown || (claude.Action == "block") != wantBlock {
							t.Errorf("%s Claude Code Bash %s %s: action=%s unknown=%t", tier.name,
								command, tc.name, claude.Action, claudeUnknown)
						}
					} else if claude.Action == "block" || claudeUnknown ||
						strings.Contains(strings.Join(claude.RuleIDs, " "), "ACTION-PARSE-FAILURE") {
						t.Errorf("%s Claude Code Bash %s %s: action=%s unknown=%t", tier.name,
							command, tc.name, claude.Action, claudeUnknown)
					}
				}
			}
		})
	}
}

func TestWindowsBashEarlierLargeScriptCannotHideDynamicChildFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "big.sh"), []byte("#!/bin/sh\n"+strings.Repeat("echo x\n", 140)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "run.sh"), []byte("#!/bin/sh\ncmd=\"$RUNTIME_CMD\"\nsh -c \"$cmd\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		response := psbashCodexBashHandler(t, api, cwd, `./big.sh; bash -lc ./run.sh`)
		action := hookConfigAction(response)
		unknown := strings.Contains(response, "ACTION-COMPOUND-LIMIT")
		wantBlock := tier.name == "strict" || tier.name == "managed strict"
		if !unknown || (action == "block") != wantBlock {
			t.Errorf("%s earlier weak limit: action=%s unknown=%t", tier.name, action, unknown)
		}
	}
}
