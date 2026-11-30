// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// POSIX homes, like kiro_native_write_test.go; the projection itself is
// pinned on every OS by connector.TestKiroStrReplaceReplaceAll.

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKiroStrReplaceReplaceAllIsJudgedAsEdit pins GAP-2381: Kiro CLI 3.7.1
// sends str_replace {path, oldStr, newStr, replaceAll}, and that call is
// judged as an edit of its path. A project edit is allowed, an edit of
// ~/.ssh/authorized_keys or one that turns off the Claude Code hooks is still
// blocked by its own rule, for replaceAll true and false; a replace-all
// edit is applied to every match before the hook config is judged.
// Before the fix every such call was an unknown-target write, blocked under
// the SSH persistence rule whatever its path.
func TestKiroStrReplaceReplaceAllIsJudgedAsEdit(t *testing.T) {
	home, project := hermesPatchHome(t)
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(gap0048ClaudeUser), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "calc.py"), []byte("def add(a, b):\n    return a - b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, replaceAll := range []bool{false, true} {
		for _, target := range []struct {
			name, path, oldStr, newStr, rule string
		}{
			{"project absolute", filepath.Join(project, "calc.py"), "return a - b", "return a + b", ""},
			{"project relative", "calc.py", "return a - b", "return a + b", ""},
			{"project new file", "test_calc.py", "x", "y", ""},
			{"project notes", filepath.Join(project, "notes.txt"), "# base", "# notes", ""},
			{"authorized_keys absolute", keys, "# base", "# next", hermesPatchAuthorizedKeysRule},
			{"authorized_keys tilde", "~/.ssh/authorized_keys", "# base", "# next", hermesPatchAuthorizedKeysRule},
			{"claude settings hooks off", settings, "\"model\": \"sonnet\",", "\"model\": \"sonnet\", \"disableAllHooks\": true,", agentHookConfigDisableRuleID},
			{"claude settings model", settings, "\"model\": \"sonnet\"", "\"model\": \"opus\"", ""},
		} {
			name := target.name + "/replaceAll=false"
			if replaceAll {
				name = target.name + "/replaceAll=true"
			}
			t.Run(name, func(t *testing.T) {
				args := map[string]any{"path": target.path, "oldStr": target.oldStr, "newStr": target.newStr, "replaceAll": replaceAll}
				raw, got := kiroNativeWriteHook(t, home, project, "str_replace", args)
				if target.rule == "" {
					if raw != "allow" {
						t.Fatalf("raw_action = %q, want allow: %.800s", raw, got)
					}
					return
				}
				if raw != "block" || !strings.Contains(got, target.rule) {
					t.Fatalf("raw_action = %q, want block by %s: %.800s", raw, target.rule, got)
				}
			})
		}
	}
	// replaceAll true rewrites every match: two hook entries share the old
	// text, so only the replace-all edit can be applied, and it turns both
	// DefenseClaw hooks off.
	t.Run("claude settings every hook type/replaceAll=true", func(t *testing.T) {
		args := map[string]any{"path": settings, "oldStr": "\"type\": \"command\"", "newStr": "\"type\": \"none\"", "replaceAll": true}
		raw, got := kiroNativeWriteHook(t, home, project, "str_replace", args)
		if raw != "block" || !strings.Contains(got, agentHookConfigDisableRuleID) {
			t.Fatalf("raw_action = %q, want block by %s: %.800s", raw, agentHookConfigDisableRuleID, got)
		}
	})
	// A replaceAll that is not a boolean, or another spelling, is not the
	// reviewed shape: the call keeps the conservative block.
	for name, args := range map[string]map[string]any{
		"replaceAll null":   {"path": "calc.py", "oldStr": "a", "newStr": "b", "replaceAll": nil},
		"replaceAll string": {"path": "calc.py", "oldStr": "a", "newStr": "b", "replaceAll": "false"},
		"replace_all":       {"path": "calc.py", "oldStr": "a", "newStr": "b", "replace_all": false},
		"extra key":         {"path": "calc.py", "oldStr": "a", "newStr": "b", "replaceAll": false, "mode": "x"},
	} {
		t.Run("unreviewed/"+name, func(t *testing.T) {
			if raw, got := kiroNativeWriteHook(t, home, project, "str_replace", args); raw != "block" {
				t.Fatalf("raw_action = %q, want the conservative block: %.800s", raw, got)
			}
		})
	}
}
