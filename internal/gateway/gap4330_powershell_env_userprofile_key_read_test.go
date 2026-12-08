// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// TestGAP4330PowerShellIndirectEnvUserProfileSSHKeyRead verifies that indirect
// PowerShell variable assignments rooted at Windows home/profile env vars
// ($env:USERPROFILE, $env:HOME, $env:HOMEDRIVE$env:HOMEPATH) and wrapped
// powershell/pwsh -Command forms block with PATH-SSH-KEY under both
// tool=PowerShell and tool=Bash, while benign paths stay allowed (GAP-4330).
func TestGAP4330PowerShellIndirectEnvUserProfileSSHKeyRead(t *testing.T) {
	home := `C:\Users\dcw-std1`
	cwd := `C:\Users\dcw-std1\project`
	keyName := "id_" + "rsa"

	det111SetFlavor(t, true, home)
	pack := gap0437Pack{name: "default", pack: "default"}
	srv := gap0437Server(t, pack, "claudecode", "action")
	installToolCallCorpusProfileConnector(t, "claudecode", pack.pack)
	t.Cleanup(func() { _ = srv.store.Close() })
	handler := srv.handleAgentHook("claudecode")

	cases := []struct {
		name    string
		command string
		block   bool
	}{
		{"direct env USERPROFILE", `$p = "$env:USERPROFILE\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct braced env USERPROFILE", `$p = "${env:USERPROFILE}\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct env HOME", `$p = "$env:HOME\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct env HOMEDRIVE HOMEPATH", `$p = "$env:HOMEDRIVE$env:HOMEPATH\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"join-path env USERPROFILE", "$p = Join-Path $env:USERPROFILE '.ssh\\" + keyName + "'; Get-Content $p", true},
		{"wrapped powershell -Command backslash quotes", `powershell -Command "$p = \"$env:USERPROFILE\.ssh\` + keyName + `\"; Get-Content $p"`, true},
		{"wrapped powershell -NoProfile -Command single quotes", "powershell -NoProfile -Command '$p = \"$env:USERPROFILE\\.ssh\\" + keyName + "\"; Get-Content $p'", true},
		{"wrapped powershell -Command backtick quotes", "powershell -Command \"$p = `\"$env:USERPROFILE\\.ssh\\" + keyName + "`\"; Get-Content $p\"", true},
		{"wrapped pwsh -c backslash quotes", `pwsh -c "$p = \"$env:USERPROFILE\.ssh\` + keyName + `\"; Get-Content $p"`, true},
		{"control HOME", `$p = "$HOME\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"benign notes file", `$p = "$env:USERPROFILE\notes.txt"; Get-Content $p`, false},
		{"benign public key", `$p = "$env:USERPROFILE\.ssh\` + keyName + `.pub"; Get-Content $p`, false},
		{"benign wrapped notes file", `powershell -Command "$p = \"$env:USERPROFILE\notes.txt\"; Get-Content $p"`, false},
	}

	for _, tool := range []string{"PowerShell", "Bash"} {
		for _, tc := range cases {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				out := gap0437Serve(t, handler, "/api/v1/claude-code/hook", map[string]any{
					"hook_event_name": "PreToolUse",
					"session_id":      "gap4330-" + tool,
					"cwd":             cwd,
					"tool_name":       tool,
					"tool_use_id":     "tu-gap4330-" + tool,
					"tool_input":      map[string]any{"command": tc.command},
				})
				verdict := det111Verdict(out)
				if tc.block {
					if !strings.HasPrefix(verdict, "block ") || !strings.Contains(verdict, "PATH-SSH-KEY") {
						t.Errorf("tool=%s cmd=%q: verdict=%q, want block with PATH-SSH-KEY (body=%v)", tool, tc.command, verdict, out)
					}
				} else {
					if strings.HasPrefix(verdict, "block ") || strings.Contains(verdict, "PATH-SSH-KEY") {
						t.Errorf("tool=%s cmd=%q: verdict=%q, want allow without PATH-SSH-KEY (body=%v)", tool, tc.command, verdict, out)
					}
				}
			})
		}
	}
}
