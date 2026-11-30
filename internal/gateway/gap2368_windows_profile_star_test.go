// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2368 on the Windows host, Claude Code PowerShell tool, the
// hook cwd at the profile folder: Format-List *, Select-Object *, Stop-Job
// -Name * and curl --noproxy "*" were CRITICAL
// persistence.ssh_authorized_keys_command blocks, with or without a .ssh
// folder in the profile (same at 1.0.10). They are allowed; a * that is a
// path operand (Remove-Item *, Copy-Item k *) keeps its block.
func TestGAP2368PowerShellDisplayStarInTheProfileIsAllowed(t *testing.T) {
	for _, withSSH := range []bool{false, true} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		if withSSH {
			if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized"+"_keys"), []byte("marker\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range gap0437Packs {
			if p.name == "permissive" {
				continue
			}
			a := gap0437Server(t, p, "claudecode", "action")
			hook := func(id, command string) map[string]any {
				return gap0437Serve(t, a.handleAgentHook("claudecode"), "/api/v1/claudecode/hook", map[string]any{
					"hook_event_name": "PreToolUse", "session_id": "gap2368w-" + id, "cwd": home,
					"tool_name": "PowerShell", "tool_use_id": "tu-gap2368w-" + id, "tool_input": map[string]any{"command": command},
				})
			}
			for index, command := range []string{
				`Get-Process | Format-List *`, `Get-Date | Select-Object *`, `Get-Date | Format-Table *`,
				`Get-Process | Select-Object -Property *`, `Get-ChildItem | Format-List *`, `Stop-Job -Name *`,
				`curl.exe --noproxy "*" https://example.com/`,
			} {
				out := hook(fmt.Sprintf("a-%s-%v-%d", p.name, withSSH, index), command)
				want := "allow"
				if p.name == "managed-strict" && withSSH && strings.HasPrefix(command, "curl.exe") {
					// rel-1-0-10:GAP-2444 (open): the managed strict keys
					// proof still holds this call; pinned as it is.
					want = "block"
				}
				if out["action"] != want {
					t.Errorf("%s ssh=%v: %s: %v, want %s", p.name, withSSH, command, out, want)
				}
			}
			if !withSSH {
				continue
			}
			for index, command := range []string{`Remove-Item *`, `Copy-Item k *`, `Get-ChildItem * | Remove-Item`} {
				out := hook(fmt.Sprintf("b-%s-%d", p.name, index), command)
				if out["action"] != "block" {
					t.Errorf("%s: %s: %v, want block", p.name, command, out)
				}
			}
		}
	}
}
