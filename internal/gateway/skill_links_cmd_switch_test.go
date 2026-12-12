// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enforce"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// Cross-OS regression for rel-1-0-10:GAP-2356: with an administrator skill deny
// list on a managed or strict gateway, `cmd //c <command>` never probes a share
// for //c (or other cmd.exe switches) and is allowed, while a denied skill
// folder or an unproven share path keeps its block.
func TestSkillLinksCmdSwitchAllowedCrossOS(t *testing.T) {
	for _, tier := range []string{"default", "strict", "managed"} {
		t.Run(tier, func(t *testing.T) {
			store, logger := newNativeSkillRuntimeTestStore(t)
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			held := filepath.Join(home, ".claude", "skills", "held")
			proj := filepath.Join(home, "proj")
			dead1 := filepath.Join(home, "dead-share-1")
			dead2 := filepath.Join(home, "dead-share-2")
			for _, dir := range []string{held, proj, dead1, dead2} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(held, "SKILL.md"), []byte("---\nname: held\n---\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := enforce.NewPolicyEngine(store).Disable("skill", "held", "quarantine failed"); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
			switch tier {
			case "strict":
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = "claudecode"
				cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), tier)
			case "managed":
				cfg.DeploymentMode = "managed_enterprise"
				cfg.Enterprise.Profile = "standalone"
			}
			api := &APIServer{store: store, logger: logger, scannerCfg: cfg}
			ctx := withManagedHookPeer(context.Background(), managedHookPeer{UID: 1001, Name: "fixture", Home: home})

			// Part 1: cmd.exe switches never ask a share and are always allowed.
			var mu sync.Mutex
			var asked []string
			rootOf := func(path string) string {
				for _, dead := range []string{dead1, dead2} {
					if path == dead || strings.HasPrefix(path, dead+string(filepath.Separator)) {
						return dead
					}
				}
				slashed := strings.ToLower(filepath.ToSlash(path))
				switch {
				case strings.HasPrefix(slashed, "//nohost"), strings.HasPrefix(slashed, "/nohost"):
					return "//nohost/share"
				case slashed == "//c", slashed == "/c", slashed == "//v:on", slashed == "/v:on":
					return "//c"
				}
				return ""
			}
			release1 := make(chan struct{})
			restore1 := overrideNetworkSharesIdle(t, rootOf, func(root string) {
				mu.Lock()
				asked = append(asked, root)
				mu.Unlock()
				<-release1
			})
			for name, value := range map[string]any{
				"cmd //c":            `cmd //c hostname`,
				"cmd //C":            `cmd //C dir`,
				"cmd //d //v:on //c": `cmd.exe //d //s //v:on //c "echo hi"`,
				"no pathconv":        `MSYS_NO_PATHCONV=1 cmd //c "tasklist | findstr claude"`,
				"argv":               []any{"cmd", "//c", "hostname"},
			} {
				func() {
					defer hookpaths.HookCall()()
					decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
						HookEventName: "PreToolUse", ToolName: "Bash", CWD: proj,
						ToolInput: map[string]interface{}{"command": value},
					})
					if matched && decision.Action == "block" {
						t.Errorf("%s: %v was refused (%s), want allow", name, value, decision.Source)
					}
				}()
			}
			mu.Lock()
			if len(asked) != 0 {
				t.Errorf("cmd switch spellings asked shares %q, want none", asked)
			}
			mu.Unlock()
			// Held skill reached through cmd //c stays blocked in every tier.
			func() {
				defer hookpaths.HookCall()()
				decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
					HookEventName: "PreToolUse", ToolName: "Bash", CWD: proj,
					ToolInput: map[string]interface{}{"command": `cmd //c cat ` + filepath.Join(held, "SKILL.md")},
				})
				if !matched || decision.Action != "block" {
					t.Errorf("held skill via cmd //c was allowed, want block")
				}
			}()
			close(release1)
			restore1()

			// Part 2: a real unanswered share path after cmd //c still triggers
			// skill-links-unproven in strict and managed tiers.
			wantUnproven := tier != "default"
			for name, value := range map[string]any{
				"switch share listing": `cmd //c dir //nohost/share`,
				"switch then share":    `cmd //c hostname && ls //nohost/share`,
			} {
				release := make(chan struct{})
				restore := overrideNetworkSharesIdle(t, rootOf, func(string) { <-release })
				func() {
					defer hookpaths.HookCall()()
					for _, dir := range []string{dead1, dead2} {
						_, _ = hookpaths.Lstat(filepath.Join(dir, "notes.txt"))
					}
					decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
						HookEventName: "PreToolUse", ToolName: "Bash", CWD: proj,
						ToolInput: map[string]interface{}{"command": value},
					})
					blocked := matched && decision.Action == "block"
					if blocked != wantUnproven {
						t.Errorf("share %s: blocked=%t, want %t", name, blocked, wantUnproven)
					}
					if blocked && decision.Source != "skill-links-unproven" {
						t.Errorf("share %s: source = %q, want skill-links-unproven", name, decision.Source)
					}
				}()
				close(release)
				restore()
			}
		})
	}
}
