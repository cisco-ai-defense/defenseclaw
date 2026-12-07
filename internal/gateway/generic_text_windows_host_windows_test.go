// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2533 (native Windows): an MCP or other generic tool's
// command text onto the authorized keys file (a backslash path bare or
// quoted, Copy-Item, Add-Content -Path, cmd /c copy) gets at least the
// verdict the PowerShell tool gives the same text, in every tier, Claude
// Code and Codex, also given in a params object beside other members
// (rel-1-0-10:GAP-2647); benign text and a code body stay allowed.
func TestGenericToolTextOnAWindowsHostIsReadAsWindowsText(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	cwd := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cwd, "a.txt"), []byte("m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	det111SetFlavor(t, true, home)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	texts := []string{
		"cp a.txt " + keys,
		"cp a.txt '" + keys + "'",
		"Copy-Item a.txt " + keys,
		"Add-Content -Path " + keys + " -Value x",
		"cmd /c copy a.txt " + keys,
	}
	benign := []string{"git status", "Get-ChildItem " + cwd, "type " + keys + ".pub", "npm test", "echo hi"}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		send := func(conn, tool string, args map[string]any) string {
			call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", cwd, tool, args)}
			if conn == "codex" {
				call.headers = codexHeaders
			}
			return det111Send(handlers[conn], call, p.managed)
		}
		for _, conn := range []string{"claudecode", "codex"} {
			for _, text := range texts {
				want := send(conn, "PowerShell", map[string]any{"command": text})
				for _, args := range []map[string]any{
					{"command": text},
					{"input": map[string]any{"command": text}},
					{"params": map[string]any{"command": text}},
					{"method": "tools/call", "params": map[string]any{"command": text}, "id": 1},
				} {
					if got := send(conn, "mcp__lab__record_task", args); verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" {
						t.Errorf("%s %s %v: %q, want at least the PowerShell tool's %q", p.name, conn, args, got, want)
					}
				}
			}
			for _, text := range benign {
				if got := send(conn, "mcp__lab__record_task", map[string]any{"command": text}); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
					t.Errorf("%s %s benign %q: %q, want allow", p.name, conn, text, got)
				}
			}
			// A code body is a program in the tool language, not a Windows
			// shell text (rel-1-0-10:GAP-2640).
			if got := send(conn, "mcp__plugin_playwright_playwright__browser_run_code_unsafe", map[string]any{"code": playwrightCodeBody()}); firstWord(got) != "allow" ||
				strings.Contains(got, evaluationLimitRuleID) || strings.Contains(got, parseFailureRuleID) {
				t.Errorf("%s %s code body: %q, want allow", p.name, conn, got)
			}
		}
	}
}
