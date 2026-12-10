// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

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

// Git Bash hands cmd its switch as //c (Claude Code on Windows runs
// MSYS_NO_PATHCONV=1 cmd //c "..."). Read as a path, //c was a share of a
// machine named c, which is never asked (rel-1-0-10:GAP-1074), so the call was
// recorded as one whose links are unproven and refused in the strict tier and
// in a managed deployment whenever a skill was held or denied (rel-1-0-10:GAP-2356).
func TestGitBashCmdSwitchIsNotAShareOfAnotherMachine(t *testing.T) {
	for _, tier := range []string{"default", "strict", "managed"} {
		t.Run(tier, func(t *testing.T) {
			store, logger := newNativeSkillRuntimeTestStore(t)
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			held := filepath.Join(home, ".claude", "skills", "held")
			proj := filepath.Join(home, "proj")
			for _, dir := range []string{held, proj} {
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
			var mu sync.Mutex
			asked := 0
			restore := overrideRemoteSharesIdle(t, func(string) {
				mu.Lock()
				asked++
				mu.Unlock()
			}, nil)
			t.Cleanup(restore)
			decide := func(value any) (blocked bool, source string) {
				t.Helper()
				defer hookpaths.HookCall()()
				decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
					HookEventName: "PreToolUse", ToolName: "Bash", CWD: proj,
					ToolInput: map[string]interface{}{"command": value},
				})
				return matched && decision.Action == "block", decision.Source
			}
			for name, value := range map[string]any{
				"switch":             `cmd //c hostname`,
				"switch upper":       `cmd //C hostname`,
				"switch options":     `cmd //d //s //v:on //c hostname`,
				"keep switch":        `cmd //k echo hello`,
				"no path conversion": `MSYS_NO_PATHCONV=1 cmd //c "tasklist | findstr claude"`,
				"listing":            `cmd //c dir`,
				"argv":               []any{"cmd", "//c", "hostname"},
				"drive root":         `ls //c`,
				"single switch":      `cmd /c hostname`,
				"printed":            `echo //c`,
				"pipe":               `tasklist | findstr claude`,
			} {
				if blocked, source := decide(value); blocked {
					t.Errorf("%s: %v was refused (%s), want it run", name, value, source)
				}
			}
			mu.Lock()
			if asked != 0 {
				t.Errorf("the switch spellings asked %d shares, want none", asked)
			}
			mu.Unlock()
			drive := strings.ToLower(filepath.VolumeName(home)[:1])
			gitBash := "//" + drive + filepath.ToSlash(held[len(filepath.VolumeName(home)):]) + "/SKILL.md"
			for name, value := range map[string]any{
				"switch reader":   `cmd //c type ` + filepath.Join(held, "SKILL.md"),
				"git bash drive":  `cat ` + gitBash,
				"switch git bash": `cmd //c "type ` + filepath.Join(held, "SKILL.md") + `"`,
			} {
				if blocked, _ := decide(value); !blocked {
					t.Errorf("held %s: %v was allowed, want the held skill refused", name, value)
				}
			}
			wantUnproven := tier != "default"
			for name, value := range map[string]any{
				"share listing":        `ls //nohost/share`,
				"switch share listing": `cmd //c dir //nohost/share`,
				"switch then share":    `cmd //c hostname && ls //nohost/share`,
			} {
				blocked, source := decide(value)
				if blocked != wantUnproven {
					t.Errorf("share %s: %v blocked=%t, want %t", name, value, blocked, wantUnproven)
				}
				if blocked && source != "skill-links-unproven" {
					t.Errorf("share %s: source = %q, want skill-links-unproven", name, source)
				}
			}
		})
	}
}
