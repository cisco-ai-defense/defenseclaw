// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSecureClientShellChecksLateQuarantineBeforeOutput(t *testing.T) {
	forceManagedShellGuard(t)
	for _, test := range []struct {
		product, script, outputField, input string
		args                                []string
	}{
		{"claudecode", "claude-code-hook.sh", "claude_code_output", `{"hook_event_name":"UserPromptSubmit","cursor_version":"3","prompt":"fixture"}`, nil},
		{"codex", "codex-hook.sh", "codex_output", `{"hook_event_name":"UserPromptSubmit","prompt":"fixture"}`,
			[]string{"--event", "UserPromptSubmit", "--hook-contract", "codex-hooks-v4"}},
		{"cursor", "cursor-hook.sh", "hook_output", `{"hook_event_name":"beforeSubmitPrompt","cursor_version":"3","prompt":"fixture"}`, nil},
		{"copilot", "copilot-hook.sh", "hook_output", `{"sessionId":"fixture","toolName":"shell","toolArgs":{"command":"echo fixture"}}`,
			[]string{"--event", "preToolUse"}},
	} {
		t.Run(test.product, func(t *testing.T) {
			home := t.TempDir()
			data := filepath.Join(home, ".defenseclaw")
			hooks := filepath.Join(data, "hooks")
			engaged := filepath.Join(home, "engaged")
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				if _, err := fmt.Fprintf(w, `{"action":"allow",%q:{"message":"original Gateway output"}}`, test.outputField); err != nil {
					t.Errorf("write Gateway reply: %v", err)
					return
				}
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Errorf("flush Gateway reply: %v", err)
					return
				}
				// The Gateway has chosen and sent an allow. Simulate Engage
				// before the shell can finish consuming that reply.
				if err := os.WriteFile(engaged, nil, 0o600); err != nil {
					t.Errorf("engage fixture: %v", err)
				}
			}))
			defer server.Close()
			if err := writeHookScriptsCommonWithTransport(hooks, strings.TrimPrefix(server.URL, "http://"), managedHookTestToken,
				"open", HookFailModeSourceConfig, []string{test.script}, true, test.product, true, "", "", true, true); err != nil {
				t.Fatal(err)
			}
			if test.product == "claudecode" {
				// A user can create both legacy bridge markers. Neither proves
				// that this Claude hook can leave enforcement to Cursor.
				if err := os.WriteFile(filepath.Join(hooks, ".hook-cursor.token"), []byte("unverified-token\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(hooks, "cursor-hook.sh"), []byte("#!/bin/bash\n# defenseclaw-managed-hook v7\n"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(hooks, test.script)
			render, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			const probeOutput = `{"decision":"local veto fixture"}`
			// Substitute only the installed protected reader in the test
			// render. The Darwin probe tests cover its real native decisions.
			probe := `defenseclaw_secure_client_quarantine() {
  [ "$1" = --reply ] && [ -n "$2" ] && [ "$4" = "$DCLAW_TEST_PRODUCT" ] &&
    [ -f "$DCLAW_TEST_ENGAGED" ] || return 1
  case "$3" in
    *'"action":"allow"'*) printf '%s\n' '` + probeOutput + `' ;;
    *) return 1 ;;
  esac
}
`
			if !strings.Contains(string(render), secureClientShellQuarantine) {
				t.Fatal("managed macOS quarantine probe missing from the render")
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(render), secureClientShellQuarantine, probe, 1)), 0o700); err != nil {
				t.Fatal(err)
			}
			env := []string{"HOME=" + home, "DEFENSECLAW_HOME=" + data, "DCLAW_TEST_ENGAGED=" + engaged, "DCLAW_TEST_PRODUCT=" + test.product}
			exit, stdout, stderr := runShellHookWith(t, path, test.args, env, test.input)
			if exit != 0 || strings.TrimSpace(stdout) != probeOutput || requests.Load() != 1 {
				t.Fatalf("exit %d, stdout %q, stderr %q, Gateway requests %d", exit, stdout, stderr, requests.Load())
			}
		})
	}
}

func TestSecureClientQuarantineHostCheckIgnoresInheritedOSTYPE(t *testing.T) {
	// Isolate the real host guard from the installed-path custody checks.
	guard, _, ok := strings.Cut(secureClientShellQuarantine, "  local selector=")
	if !ok {
		t.Fatal("quarantine probe host guard is missing")
	}
	cmd := exec.Command("/bin/bash", "-c", guard+"  return 0\n}\ndefenseclaw_secure_client_quarantine\n")
	ostype := "darwin"
	if runtime.GOOS == "darwin" {
		ostype = "linux-gnu"
	}
	cmd.Env = []string{"OSTYPE=" + ostype, "BASH_VERSINFO=spoof"}
	out, err := cmd.CombinedOutput()
	if runtime.GOOS == "darwin" {
		if err != nil {
			t.Fatalf("macOS quarantine guard rejected the host: %v, %s", err, out)
		}
		return
	}
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("quarantine guard should reject this host: %v, %s", err, out)
	}
}
