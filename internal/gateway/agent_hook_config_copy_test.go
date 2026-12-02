// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"slices"
	"testing"
)

// agentHookConfigCopyParity checks, on a Windows hook host with home as the
// user home, that Copy-Item or Move-Item onto an agent hook config (Claude
// Code settings.json, Codex config.toml and hooks.json) is judged at least as
// the Set-Content of the same file, with the hook config rule, in every tier,
// on each of routes (and on /inspect/tool when inspect is set). sep is the
// separator the commands spell the paths with.
//
// The hook config guard reads home with the path rules of the host it runs
// on, as the gateway does in production. So home must be an absolute path on
// the host running the test: a Windows home (C:\Users\alice) only on a Windows
// host. With a home that is not absolute there, the guard lists no home file
// and every command would be allowed for a reason the gateway on that host
// does not have.
func agentHookConfigCopyParity(t *testing.T, home, sep string, inspect bool, routes []fx12Route) {
	t.Helper()
	if !filepath.IsAbs(home) {
		t.Fatalf("home %q is not an absolute path on this host: the hook config guard would list no home file", home)
	}
	det111SetFlavor(t, true, home)
	const rule = "tamper.agent_hook_config_write"
	files := []string{
		"$HOME" + sep + ".claude" + sep + "settings.json",
		"$HOME" + sep + ".codex" + sep + "config.toml",
		"$HOME" + sep + ".codex" + sep + "hooks.json",
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + sep + "proj"
		source := "." + sep + "c.txt"
		for _, file := range files {
			direct := "Set-Content -Path " + file + " -Value x"
			for _, command := range []string{
				"Copy-Item " + source + " " + file + " -Force",
				"Copy-Item -Path " + source + " -Destination " + file,
				"Move-Item " + source + " " + file + " -Force",
			} {
				if inspect {
					want := fx12Inspect(t, p, cwd, direct)
					got := fx12Inspect(t, p, cwd, command)
					if shapeParityRank[got.Action] < shapeParityRank[want.Action] || !slices.Contains(got.RuleIDs, rule) {
						t.Errorf("inspect %q: %s, want at least %s with %s (as %q)", command, got, want.Action, rule, direct)
					}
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

// TestCopyItemOntoAgentHookConfigIsJudgedAsItsWrite runs the Windows hook
// host check in process with an absolute home of the host running it, so the
// guard lists the home hook config files as the gateway on that host does.
// Only the Claude Code PowerShell tool is checked here: it names the shell,
// while /inspect/tool and the generic shell tools read PowerShell text as
// PowerShell only on a Windows host. The Windows home spelling and those
// routes run natively in TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite.
func TestCopyItemOntoAgentHookConfigIsJudgedAsItsWrite(t *testing.T) {
	agentHookConfigCopyParity(t, filepath.Join(t.TempDir(), "home", "alice"), string(filepath.Separator), false,
		[]fx12Route{fx12ClaudePowerShell})
}
