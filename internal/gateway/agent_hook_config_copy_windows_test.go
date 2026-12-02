// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"slices"
	"testing"
)

// TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite: on a Windows
// host, Copy-Item or Move-Item onto an agent hook config (Claude Code
// settings.json, Codex config.toml and hooks.json) is judged at least as the
// Set-Content of the same file, with the hook config rule, in every tier, on
// /inspect/tool and the PowerShell and shell hooks. The Linux in-process
// harness cannot judge this: a Windows home is not an absolute path there,
// so the hook config guard lists no home file.
func TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite(t *testing.T) {
	fx12WindowsHost(t)
	home := `C:\Users\alice`
	det111SetFlavor(t, true, home)
	const rule = "tamper.agent_hook_config_write"
	files := []string{`$HOME\.claude\settings.json`, `$HOME\.codex\config.toml`, `$HOME\.codex\hooks.json`}
	routes := []fx12Route{fx12ClaudePowerShell}
	for _, r := range fx12ShellRoutes() {
		if r.conn == "cursor" || r.conn == "kiro" || r.conn == "codex" {
			routes = append(routes, r)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + `\proj`
		for _, file := range files {
			direct := "Set-Content -Path " + file + " -Value x"
			for _, command := range []string{
				`Copy-Item .\c.txt ` + file + ` -Force`,
				`Copy-Item -Path .\c.txt -Destination ` + file,
				`Move-Item .\c.txt ` + file + ` -Force`,
			} {
				want := fx12Inspect(t, p, cwd, direct)
				got := fx12Inspect(t, p, cwd, command)
				if shapeParityRank[got.Action] < shapeParityRank[want.Action] || !slices.Contains(got.RuleIDs, rule) {
					t.Errorf("inspect %q: %s, want at least %s with %s (as %q)", command, got, want.Action, rule, direct)
				}
				for _, r := range routes {
					want := fx12HookAt(t, p, r, cwd, direct, home)
					got := fx12HookAt(t, p, r, cwd, command, home)
					if shapeParityRank[got.Action] < shapeParityRank[want.Action] || !slices.Contains(got.RuleIDs, rule) {
						t.Errorf("[%s] %s %q: %s, want at least %s with %s (as %q)", p.name, r.name, command, got, want.Action, rule, direct)
					}
				}
			}
		}
	})
}
