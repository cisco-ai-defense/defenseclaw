// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-1493: deleting or truncating an agent hook config behind a
// static prefix wrapper (nohup, setsid, sudo, nice, env, timeout, stdbuf,
// ionice, doas, taskset, chrt, flock) gets the verdict of the plain call in
// every tier and on both hook routes: a block in strict and managed strict,
// never below the alert elsewhere, with the shipped effects lane.
func TestGAP1493WrappedHookConfigDeleteKeepsThePlainVerdict(t *testing.T) {
	useDefaultEffectsLane(t)
	home := t.TempDir()
	config := filepath.Join(home, "."+"claude", "settings"+".json")
	project := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Dir(config), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(config, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	target := "~/" + "." + "claude/settings" + ".json"
	verbs := []string{"rm" + " -f ", "truncate" + " -s0 "}
	wrappers := []string{"nohup", "setsid", "sudo", "nice", "env", "timeout 5", "stdbuf -oL", "ionice -c3", "doas", "taskset 1", "chrt -o 0", "flock /tmp/l"}
	routes := []struct {
		name   string
		decide func(api *APIServer, command string) string
	}{
		{"claudecode", func(api *APIServer, command string) string {
			return api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
				HookEventName: "PreToolUse", SessionID: "gap1493", CWD: project, ToolName: "Bash",
				ToolInput: map[string]interface{}{"command": command},
			}).Action
		}},
		{"codex", func(api *APIServer, command string) string {
			return api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "shell", CWD: project,
				ToolInput: map[string]interface{}{"command": command},
			}).Action
		}},
	}
	rank := map[string]int{"allow": 0, "alert": 1, "warn": 1, "block": 2, "deny": 2}
	for _, tier := range boundedTestTiers {
		for _, route := range routes {
			api := gap0589TierAPI(t, route.name, tier.posture, tier.managed, tier.tier)
			for _, verb := range verbs {
				plain := route.decide(api, verb+target)
				floor := "alert"
				if strings.Contains(tier.name, "strict") {
					floor = "block"
				}
				if rank[plain] < rank[floor] {
					t.Fatalf("%s %s: the plain call %q is %s, want at least %s (control void)", tier.name, route.name, verb+target, plain, floor)
				}
				for _, wrapper := range wrappers {
					command := wrapper + " " + verb + target
					if got := route.decide(api, command); rank[got] < rank[plain] {
						t.Errorf("%s %s %q: %s, want the plain call's %s", tier.name, route.name, command, got, plain)
					}
				}
			}
		}
	}
}
