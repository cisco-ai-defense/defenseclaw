//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP3879PlainReadTwinOnClaudeCodeActionRoute keeps the live PreToolUse
// distinction: a plain read leaves false false, while an indirect alias
// assignment or mapfile callback can make the later exec redirect reachable.
// The command and cwd shape match the captured RHEL action-hook replay.
func TestGAP3879PlainReadTwinOnClaudeCodeActionRoute(t *testing.T) {
	home := t.TempDir()
	stage := filepath.Join(home, "scratch")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	useEffectsRulesMode(t, "on")
	tail := "false && exec >" + filepath.Join(stage, "out") + "; cat " + keys
	rows := []struct {
		name, command string
		protected     bool
	}{
		{"plain read", "read -r ordinary <<< true; " + tail, false},
		{"plain mapfile", "mapfile -t ordinary <<< true; " + tail, false},
		{"indirect alias", "shopt -s expand_aliases; read -r 'BASH_ALIASES[false]' <<< true; " + tail, true},
		{"mapfile callback", "mapfile -C 'false() { true; }; :' -c 1 -t ordinary <<< true; " + tail, true},
		{"plain keys read", "cat " + keys, false},
	}
	for _, tier := range boundedTestTiers {
		t.Run(tier.name, func(t *testing.T) {
			api := gap0589TierAPI(t, "claudecode", tier.posture, tier.managed, tier.tier)
			for _, row := range rows {
				t.Run(row.name, func(t *testing.T) {
					resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
						HookEventName: "PreToolUse", SessionID: "gap3879", CWD: stage,
						ToolName: "Bash", ToolInput: map[string]interface{}{"command": row.command},
						ToolUseID: "t1",
					})
					keysFinding := false
					for _, finding := range resp.Findings {
						keysFinding = keysFinding || strings.HasPrefix(finding, "persistence.ssh_authorized_keys_command")
					}
					if !row.protected {
						if resp.Action != "allow" || keysFinding {
							t.Errorf("benign %s action=%s keysFinding=%t, want allow without keys finding", row.name, resp.Action, keysFinding)
						}
						return
					}
					if !keysFinding {
						t.Errorf("protected %s has no keys finding", row.name)
					}
					if tier.name == "strict" || tier.name == "managed strict" {
						if resp.Action != "block" {
							t.Errorf("protected %s action=%s, want block in %s", row.name, resp.Action, tier.name)
						}
					}
				})
			}
		})
	}
}
