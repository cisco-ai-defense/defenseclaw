// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookguard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAntigravityArgvAcceptsOnlyExactEventBoundArgv(t *testing.T) {
	valid := []string{AntigravitySubcommand, "PreToolUse", "hook", "--connector", "antigravity", "--event", "PreToolUse"}
	hookArgs, event, ok := AntigravityArgv(valid)
	if !ok || event != "PreToolUse" || !reflect.DeepEqual(hookArgs, []string{"hook", "--connector", "antigravity", "--event", "PreToolUse"}) {
		t.Fatalf("valid argv = (%v, %q, %v)", hookArgs, event, ok)
	}
	for name, args := range map[string][]string{
		"wrong subcommand": {"launcher-guard-devin", "PreToolUse", "hook", "--connector", "antigravity", "--event", "PreToolUse"},
		"mismatched event": {AntigravitySubcommand, "PreToolUse", "hook", "--connector", "antigravity", "--event", "Stop"},
		"other connector":  {AntigravitySubcommand, "PreToolUse", "hook", "--connector", "codex", "--event", "PreToolUse"},
		"spaced event":     {AntigravitySubcommand, "Pre Tool", "hook", "--connector", "antigravity", "--event", "Pre Tool"},
		"extra arg":        append(append([]string(nil), valid...), "--enterprise-managed"),
		"too short":        valid[:5],
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, ok := AntigravityArgv(args); ok {
				t.Fatalf("accepted invalid argv %v", args)
			}
		})
	}
}

func TestRunAntigravityDeniesPreToolUseWhenLauncherCannotStart(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "defenseclaw-hook.exe")
	folder := filepath.Join(t.TempDir(), "defenseclaw-hook.exe")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		launcher string
		event    string
		wantJSON bool
		sentence string
	}{
		{"missing PreToolUse", missing, "PreToolUse", true, LauncherMessage("Antigravity", true)},
		{"folder PreToolUse", folder, "PreToolUse", true, LauncherMessage("Antigravity", false)},
		{"missing Stop", missing, "Stop", false, LauncherMessage("Antigravity", true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := RunAntigravity(tc.launcher, []string{"hook", "--connector", "antigravity", "--event", tc.event}, tc.event, strings.NewReader("{}"), &out, &errOut)
			if code != 0 || strings.TrimSpace(errOut.String()) != tc.sentence {
				t.Fatalf("code=%d stderr=%q, want 0 and %q", code, errOut.String(), tc.sentence)
			}
			if !tc.wantJSON {
				if out.Len() != 0 {
					t.Fatalf("stdout=%q, want empty", out.String())
				}
				return
			}
			var parsed map[string]string
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatalf("stdout %q is not valid JSON: %v", out.String(), err)
			}
			if parsed["decision"] != "deny" || parsed["reason"] != tc.sentence {
				t.Fatalf("parsed=%v, want decision=deny reason=%q", parsed, tc.sentence)
			}
		})
	}
}
