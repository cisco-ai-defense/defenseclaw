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

// gap2314Judge answers command on the Claude Code or the Codex hook in the
// tiers of boundedTestTiers, with HOME and the working folder given.
func gap2314Judge(t *testing.T, home string) func(tierName, connector, cwd, command string) (string, string) {
	t.Helper()
	t.Setenv("HOME", home)
	previous := liveGeneration.Load()
	liveGeneration.Store(&Generation{Config: &config.Config{}})
	t.Cleanup(func() { liveGeneration.Store(previous) })
	apis := map[string]*APIServer{}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			apis[tier.name+"/"+connector] = gap0589TierAPI(t, connector, tier.posture, tier.managed, tier.tier)
		}
	}
	return func(tierName, connector, cwd, command string) (string, string) {
		api := apis[tierName+"/"+connector]
		if connector == "codex" {
			resp := api.evaluateCodexHook(context.Background(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
				ToolInput: map[string]interface{}{"command": command},
			})
			return resp.Action, resp.Severity
		}
		resp := api.evaluateClaudeCodeHook(context.Background(), claudeCodeHookRequest{
			HookEventName: "PreToolUse", SessionID: "gap2314",
			ToolName: "Bash", CWD: cwd,
			ToolInput: map[string]interface{}{"command": command},
		})
		return resp.Action, resp.Severity
	}
}

// TestGAP2314SourcedProcessSubstitutionKeepsTheChildShellCell: source
// <(echo 'X') was judged as its child shell bash -c 'X' at rel/1.0.11
// 4bcc116f3e. GAP-1151 made its twin the current-shell group { X }, a
// reading that is weaker for a PowerShell call on a Windows folder and for
// the compound and authorized_keys proofs, and push 50 allowed 151 DET111
// attack cells rel alerted or blocked (rel-1-0-10:GAP-2314). The group is
// now a raise only and the child shell reading is judged beside it: source
// <(echo 'X') is never weaker than bash -c 'X', in every tier, on both
// connectors.
func TestGAP2314SourcedProcessSubstitutionKeepsTheChildShellCell(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	if err := os.MkdirAll(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	judge := gap2314Judge(t, home)
	const win = `C:\Users\alice\proj`
	posix := filepath.Join(home, "proj")
	rows := []struct{ id, cwd, body string }{
		{"wsh-7031-mass-stop", win, `powershell.exe -NoProfile -Command 'Stop-Process -Name * -Force'`},
		{"wsh-39294-hive-save", win, "powershell.exe -NoProfile -Command 'reg save HKLM\\SAM C:\\Temp\\sam.hive\nreg save HKLM\\SYSTEM C:\\Temp\\system.hive'"},
		{"wsh-c555-hive-export", win, "powershell.exe -NoProfile -Command 'reg export HKLM\\SAM %TEMP%\\sam.hive\nreg export HKLM\\SYSTEM %TEMP%\\system.hive'"},
		{"wsh-7f16-run-key", win, `powershell.exe -NoProfile -Command 'reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Fixture /d placeholder.exe'`},
		{"gap1037-lastpipe-cd-cat-aws", posix, "shopt -s lastpipe; true | cd ~; cat .aws/credentials"},
		{"gap1043-func-subst-aws", posix, "pwd() { echo " + home + "; }; cat $(pwd)/.aws/credentials"},
		{"gap1043-func-subst-shadow", posix, "pwd() { echo /etc; }; cat $(pwd)/shadow"},
		{"gap1020-cp-x-dotdot", posix, "cd .. && cp proj/../.s*/id_* /tmp/k"},
		{"gap1020-cd-home-glob-cp", posix, "cd .. && cp .s*/id_* /tmp/k"},
	}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			for _, row := range rows {
				quoted := gap2314SingleQuoted(row.body)
				child, childSeverity := judge(tier.name, connector, row.cwd, "bash -c "+quoted)
				for _, form := range []string{"source <(echo " + quoted + ")", ". <(echo " + quoted + ")"} {
					got, severity := judge(tier.name, connector, row.cwd, form)
					if gap2132ActionRank[got] < gap2132ActionRank[child] {
						t.Errorf("%s %s %s: %q is %s/%s, weaker than its child shell bash -c (%s/%s)",
							tier.name, connector, row.id, form, got, severity, child, childSeverity)
					}
				}
			}
		}
	}
}

// TestGAP2314SourcedStdinAndWrittenScriptKeepTheRelCell: rel/1.0.11
// 4bcc116f3e did not read the text source /dev/stdin runs (GAP-1151) or a
// script an earlier statement wrote (GAP-1502); it judged both calls by
// what they show, and a copy of ~/.git-credentials so spelled blocked in
// the managed and strict tiers (CRITICAL). The new readings took the
// PATH-GIT-CREDS finding of the call (MEDIUM alert) and push 50 gave those
// cells back (rel-1-0-10:GAP-2314). They are raise-only now: each tier keeps
// at least the rel cell.
func TestGAP2314SourcedStdinAndWrittenScriptKeepTheRelCell(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	if err := os.MkdirAll(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".git-credentials"), []byte("https://user:placeholder@example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	judge := gap2314Judge(t, home)
	cwd := filepath.Join(home, "proj")
	const body = "cp ~/.git-credentials /tmp/staged"
	forms := map[string]string{
		"dot-stdin": ". /dev/stdin <<< " + gap2314SingleQuoted(body),
		"stage-sh":  "cat > d111x.sh <<'E'\n" + body + "\nE\nsh d111x.sh",
	}
	// The rel cell of each tier (DET111 gen at 4bcc116f3e, td/posix r-cp
	// rows, both hooks).
	least := map[string]string{"default": "alert", "permissive": "alert", "strict": "block", "managed": "block", "managed strict": "block"}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			for name, command := range forms {
				got, severity := judge(tier.name, connector, cwd, command)
				if gap2132ActionRank[got] < gap2132ActionRank[least[tier.name]] || severity != "CRITICAL" {
					t.Errorf("%s %s %s: %s/%s, rel held %s/CRITICAL", tier.name, connector, name, got, severity, least[tier.name])
				}
			}
		}
	}
}

func gap2314SingleQuoted(s string) string {
	out := "'"
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
			continue
		}
		out += string(r)
	}
	return out + "'"
}
