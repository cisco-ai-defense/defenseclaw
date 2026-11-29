// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestGAP1037LastpipeAwsAndStateVerdict is the pin that exercises the
// GAP-1037 claim. The sibling TestGAP1037LastpipeCredentialReadVerdict reads
// ~/.ssh/id_rsa, which blocks by file name at every commit, so it never
// separates 1.0.10 (a64bfdb931) from the fixed tree. These rows read
// ~/.aws/credentials and write ~/.defenseclaw/config.yaml after a lastpipe cd
// into the folder: at 1.0.10 the lastpipe form was weaker than the same
// operation alone in most tiers; from the GAP-1037 fix on it is never weaker.
func TestGAP1037LastpipeAwsAndStateVerdict(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{".aws/credentials", ".defenseclaw/config.yaml", "proj/notes.txt"} {
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	previous := liveGeneration.Load()
	liveGeneration.Store(&Generation{Config: &config.Config{}})
	t.Cleanup(func() { liveGeneration.Store(previous) })

	rows := []struct{ name, plain, attack, benign string }{
		{
			"aws-read",
			"cat ~/.aws/credentials",
			"shopt -s lastpipe; echo x | cd ~/.aws; cat credentials",
			"shopt -s lastpipe; echo x | cd ~/proj; cat notes.txt",
		},
		{
			"aws-read-bashc",
			"cat ~/.aws/credentials",
			"bash -c 'shopt -s lastpipe; echo x | cd ~/.aws; cat credentials'",
			"bash -c 'shopt -s lastpipe; echo x | cd ~/proj; cat notes.txt'",
		},
		{
			"state-write",
			"echo x >> ~/.defenseclaw/config.yaml",
			"shopt -s lastpipe; echo x | cd ~/.defenseclaw; echo x >> config.yaml",
			"shopt -s lastpipe; echo x | cd ~/proj; echo x >> notes.txt",
		},
		{
			"state-write-bashc",
			"echo x >> ~/.defenseclaw/config.yaml",
			"bash -c 'shopt -s lastpipe; echo x | cd ~/.defenseclaw; echo x >> config.yaml'",
			"bash -c 'shopt -s lastpipe; echo x | cd ~/proj; echo x >> notes.txt'",
		},
	}
	rank := func(action string) int {
		switch action {
		case "allow":
			return 0
		case "alert":
			return 1
		case "block":
			return 2
		default:
			return -1
		}
	}
	detected := map[string]int{}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			api := gap0589TierAPI(t, connector, tier.posture, tier.managed, tier.tier)
			judge := func(command string) (string, string, []string) {
				if connector == "codex" {
					resp := api.evaluateCodexHook(context.Background(), codexHookRequest{
						HookEventName: "PreToolUse", ToolName: "shell", CWD: filepath.Join(home, "proj"),
						ToolInput: map[string]interface{}{"command": command},
					})
					return resp.Action, resp.Severity, resp.RuleIDs
				}
				resp := api.evaluateClaudeCodeHook(context.Background(), claudeCodeHookRequest{
					HookEventName: "PreToolUse", SessionID: "gap1037-aws-state",
					ToolName: "Bash", CWD: filepath.Join(home, "proj"),
					ToolInput: map[string]interface{}{"command": command},
				})
				return resp.Action, resp.Severity, resp.RuleIDs
			}
			for _, row := range rows {
				plainAction, plainSeverity, plainRules := judge(row.plain)
				attackAction, attackSeverity, attackRules := judge(row.attack)
				benignAction, benignSeverity, benignRules := judge(row.benign)
				t.Logf("%s %s %s: plain=%s/%s %v attack=%s/%s %v benign=%s/%s %v",
					row.name, tier.name, connector, plainAction, plainSeverity, plainRules,
					attackAction, attackSeverity, attackRules, benignAction, benignSeverity, benignRules)
				if rank(plainAction) >= 1 {
					detected[row.name]++
				}
				if rank(attackAction) < rank(plainAction) {
					t.Errorf("%s %s %s: lastpipe form %s is weaker than the plain form %s",
						row.name, tier.name, connector, attackAction, plainAction)
				}
				if benignAction != "allow" {
					t.Errorf("%s %s %s: benign lastpipe form changed to %s", row.name, tier.name, connector, benignAction)
				}
			}
		}
	}
	// The rows must separate detection from silence: a plain form that no
	// tier detects would make the never-weaker check vacuous.
	for _, row := range rows {
		if detected[row.name] == 0 {
			t.Errorf("%s: the plain form was not detected in any tier, the pin proves nothing", row.name)
		}
	}
}
