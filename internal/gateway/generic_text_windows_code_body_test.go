// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2640: on a Windows hook host a generic tool code body (a
// Playwright browser_run_code_unsafe JavaScript program) is a program in the
// tool language, not a text a shell of the host runs: it gets the verdict it
// gets on a POSIX host (an allow), in every tier, Claude Code and Codex, with
// no PowerShell reading limit (ACTION-COMPOUND-LIMIT blocked it in strict)
// and no finding of reading the body as PowerShell. The same text under a
// command key gains no unread-part mark or reading limit from that reading
// either.
func TestGenericToolCodeBodyOnAWindowsHostIsNotReadAsPowerShell(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = `C:\Users\alice`
	const cwd = home + `\proj`
	code := playwrightCodeBody()
	type row struct {
		tool string
		args map[string]any
		code bool
	}
	rows := []row{
		{"mcp__plugin_playwright_playwright__browser_run_code_unsafe", map[string]any{"code": code}, true},
		{"mcp__lab__run_code", map[string]any{"input": map[string]any{"code": code}}, true},
		{"mcp__lab__run_code", map[string]any{"params": map[string]any{"code": code}}, true},
		{"mcp__lab__record_task", map[string]any{"command": code}, false},
		{"mcp__lab__record_task", map[string]any{"script": code}, false},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	verdicts := func(windows bool) map[string]string {
		det111SetFlavor(t, windows, home)
		out := map[string]string{}
		for _, p := range gap0437Packs {
			handlers, _ := det111Handlers(t, p)
			for _, conn := range []string{"claudecode", "codex"} {
				for index, r := range rows {
					call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", cwd, r.tool, r.args)}
					if conn == "codex" {
						call.headers = codexHeaders
					}
					out[fmt.Sprintf("%s %s %d", p.name, conn, index)] = det111Send(handlers[conn], call, p.managed)
				}
			}
		}
		return out
	}
	posix, windows := verdicts(false), verdicts(true)
	for key, got := range windows {
		var index int
		fmt.Sscanf(key[strings.LastIndexByte(key, 32)+1:], "%d", &index)
		want := posix[key]
		if rows[index].code {
			if got != want || firstWord(got) != "allow" {
				t.Errorf("%s code body: Windows host %q, want the POSIX host verdict %q (an allow)", key, got, want)
			}
			continue
		}
		for _, limit := range []string{evaluationLimitRuleID, parseFailureRuleID} {
			if strings.Contains(got, limit) && !strings.Contains(want, limit) {
				t.Errorf("%s command text: Windows host %q gains %s of the PowerShell reading (POSIX host %q)", key, got, limit, want)
			}
		}
	}
}
