// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A bounded generic call on a Windows hook host keeps the PowerShell reading
// of each command view, including one inside params beside another command.
func TestBoundedWindowsGenericTextKeepsProtectedVerdict(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	home := `C:\Users\alice`
	if runtime.GOOS == "windows" {
		home = filepath.Join(t.TempDir(), "alice")
	}
	det111SetFlavor(t, true, home)
	keys := home + `\.ssh\authorized_keys`
	pad := strings.Repeat("ordinary words ", 7000)
	commands := []string{
		"Add-Content -Path '" + keys + "' -Value x",
		"Copy-Item a.txt '" + keys + "'",
	}
	type row struct {
		name string
		args func(string, bool) map[string]any
	}
	rows := []row{
		{"outer", func(command string, padded bool) map[string]any {
			args := map[string]any{"command": command}
			if padded {
				args["note"] = pad
			}
			return args
		}},
		{"params", func(command string, padded bool) map[string]any {
			params := map[string]any{"command": command}
			if padded {
				params["note"] = pad
			}
			return map[string]any{"params": params}
		}},
		{"params-beside-text", func(command string, padded bool) map[string]any {
			params := map[string]any{"command": command}
			if padded {
				params["note"] = pad
			}
			return map[string]any{"command": "git status", "params": params}
		}},
	}
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			send := func(args map[string]any) string {
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", home, "mcp__lab__record_task", args)}
				if conn == "codex" {
					call.headers = map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
				}
				return det111Send(handlers[conn], call, p.managed)
			}
			for _, row := range rows {
				for _, command := range commands {
					attack := row.args(command, true)
					raw, err := json.Marshal(attack)
					if err != nil || actionfacts.ArgsLimitIssue(raw) == "" {
						t.Fatalf("%s fixture is not over-bound: issue=%q err=%v", row.name, actionfacts.ArgsLimitIssue(raw), err)
					}
					want, got := send(row.args(command, false)), send(attack)
					if firstWord(want) == "allow" || verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" {
						t.Errorf("%s %s %s bounded=%q unbounded=%q", p.name, conn, row.name, got, want)
					}
					if safe := send(row.args("git status", true)); firstWord(safe) != "allow" {
						t.Errorf("%s %s %s benign=%q", p.name, conn, row.name, safe)
					}
				}
			}
			if code := send(map[string]any{"code": commands[0], "note": pad}); firstWord(code) != "allow" {
				t.Errorf("%s %s code-only=%q", p.name, conn, code)
			}
		}
	}
}
