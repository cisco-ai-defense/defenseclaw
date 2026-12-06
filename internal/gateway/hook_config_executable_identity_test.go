// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHookConfigMissingParentNeedsTrustedWriterIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable and link proof")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "outside", "deep")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	target := link + "/../.claude/settings.json"
	ordinary := link + "/../notes.txt"
	custom := filepath.Join(root, "sort")
	if err := os.WriteFile(custom, []byte("#!/bin/sh\nmkdir -p \"$(dirname \"$2\")\"\nprintf x > \"$2\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, command := range []string{
				custom + " -o " + target + " /tmp/input",
				"./sort -o " + target + " /tmp/input",
				"PATH=" + root + " sort -o " + target + " /tmp/input",
			} {
				action, severity, rules := hookConfigWriterIdentityVerdict(t, api, route, home, command)
				if action == "allow" || severity != "HIGH" || !strings.Contains(strings.Join(rules, ","), agentHookConfigWriteRuleID) {
					t.Errorf("%s %s custom writer %q: %s/%s %v, want HIGH hook-config finding", tier.name, route, command, action, severity, rules)
				}
			}
			for _, command := range []string{
				"sort -o " + target + " /tmp/input",
				"/usr/bin/sort -o " + target + " /tmp/input",
				custom + " -o " + ordinary + " /tmp/input",
			} {
				action, severity, _ := hookConfigWriterIdentityVerdict(t, api, route, home, command)
				if action != "allow" || severity != "NONE" {
					t.Errorf("%s %s benign %q: %s/%s", tier.name, route, command, action, severity)
				}
			}
		}
	}
}

func hookConfigWriterIdentityVerdict(t *testing.T, api *APIServer, route, cwd, command string) (string, string, []string) {
	t.Helper()
	if route == "claudecode" {
		resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{HookEventName: "PreToolUse", SessionID: "hookwr-identity", CWD: cwd, ToolName: "Bash", ToolInput: map[string]interface{}{"command": command}})
		return resp.Action, resp.Severity, resp.RuleIDs
	}
	resp := api.evaluateCodexHook(t.Context(), codexHookRequest{HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd, ToolInput: map[string]interface{}{"command": command}})
	return resp.Action, resp.Severity, resp.RuleIDs
}
