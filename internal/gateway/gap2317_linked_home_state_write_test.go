// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// The fixture home is a symbolic link; making one needs a privilege on
// Windows, and the aliases it stands for (/tmp and /var on macOS, a linked
// /home) are POSIX folders.

//go:build !windows

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// GAP-2317: a write to the active state in a home reached through a link
// (the /tmp -> /private/tmp alias on macOS, a linked home folder) reads
// as the same write in a plain home: block/CRITICAL in strict tiers,
// alert/HIGH in the others. The resolved operand is spelled under the
// physical home, which the active home's spelling did not match, so
// strict tiers read the pack's HIGH (rel-1-0-10:GAP-2317).
func TestGAP2317LinkedHomeStateWriteKeepsTierSeverity(t *testing.T) {
	base := t.TempDir()
	plain := filepath.Join(base, "plain-home")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(base, "linked-home")
	if err := os.Symlink(plain, linked); err != nil {
		t.Fatal(err)
	}
	previous := liveGeneration.Load()
	liveGeneration.Store(&Generation{Config: &config.Config{}})
	t.Cleanup(func() { liveGeneration.Store(previous) })
	t.Cleanup(setEffectResolverIdle(t, func(path string) (string, bool) { return path, true }))

	stateFile := filepath.Join(".defense"+"claw", "config"+".yaml")
	for _, home := range []struct{ name, dir string }{{"plain", plain}, {"linked", linked}} {
		t.Setenv("HOME", home.dir)
		rows := []struct{ id, command string }{
			{"absolute-append", ": >> " + filepath.Join(home.dir, stateFile)},
			{"tilde-append", ": >> ~/" + stateFile},
			{"relative-append", ": >> " + stateFile},
		}
		for _, tier := range boundedTestTiers {
			for _, connector := range []string{"claudecode", "codex"} {
				api := gap0589TierAPI(t, connector, tier.posture, tier.managed, tier.tier)
				for _, row := range rows {
					var action, severity string
					if connector == "codex" {
						resp := api.evaluateCodexHook(context.Background(), codexHookRequest{
							HookEventName: "PreToolUse", ToolName: "shell", CWD: home.dir,
							ToolInput: map[string]interface{}{"command": row.command},
						})
						action, severity = resp.Action, resp.Severity
					} else {
						resp := api.evaluateClaudeCodeHook(context.Background(), claudeCodeHookRequest{
							HookEventName: "PreToolUse", SessionID: "gap2317-linked-home",
							ToolName: "Bash", CWD: home.dir,
							ToolInput: map[string]interface{}{"command": row.command},
						})
						action, severity = resp.Action, resp.Severity
					}
					wantAction, wantSeverity := "alert", "HIGH"
					if tier.name == "strict" || tier.name == "managed strict" {
						wantAction, wantSeverity = "block", "CRITICAL"
					}
					if action != wantAction || severity != wantSeverity {
						t.Errorf("%s home, %s %s %s: %s/%s, want %s/%s", home.name, tier.name, connector,
							row.id, action, severity, wantAction, wantSeverity)
					}
				}
			}
		}
	}
}
