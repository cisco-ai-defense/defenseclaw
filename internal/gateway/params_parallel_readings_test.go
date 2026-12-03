// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A harmless params member must not replace the command beside it. The
// independent params reading remains active for a command held there.
func TestParamsBesideCommandKeepsBothReadings(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = `C:\Users\alice`
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	type row struct {
		name            string
		windows         bool
		command, params map[string]any
	}
	rows := []row{
		{"word-list", false, map[string]any{"argv": []string{"pkill", "-f", "defenseclaw-gateway"}}, map[string]any{"command": "git status"}},
		{"spawn", false, map[string]any{"command": "pkill", "args": []string{"-f", "defenseclaw-gateway"}}, map[string]any{"command": "git status"}},
		{"windows-command", true, map[string]any{"command": `Add-Content C:\Users\alice\.ssh\authorized_keys x`}, map[string]any{"command": "echo hi"}},
		{"windows-script", true, map[string]any{"script": `Remove-Item C:\Users\alice\.defenseclaw\config.yaml`}, map[string]any{"code": "console.log(1)"}},
		{"code-only", true, map[string]any{"code": `Remove-Item C:\Users\alice\.defenseclaw\config.yaml`}, map[string]any{"command": "echo hi"}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			det111SetFlavor(t, row.windows, home)
			for _, p := range gap0437Packs {
				handlers, _ := det111Handlers(t, p)
				for _, conn := range []string{"claudecode", "codex"} {
					send := func(args map[string]any) string {
						call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", home, "mcp__lab__record_task", args)}
						if conn == "codex" {
							call.headers = codexHeaders
						}
						return det111Send(handlers[conn], call, p.managed)
					}
					padded := map[string]any{}
					for k, v := range row.command {
						padded[k] = v
					}
					padded["params"] = row.params
					got, want := send(padded), send(row.command)
					if row.name == "code-only" {
						// A code body by itself is not a Windows shell command.
						if firstWord(got) != "allow" {
							t.Errorf("%s %s code-only: %q", p.name, conn, got)
						}
					} else if firstWord(want) == "allow" {
						t.Errorf("%s %s unpadded attack was not detected: %q", p.name, conn, want)
					} else if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" && strings.Contains(got, "NONE") && firstWord(want) != "allow" {
						t.Errorf("%s %s: padded %q, command %q", p.name, conn, got, want)
					}
					if benign := send(map[string]any{"command": "git status", "params": map[string]any{"command": "echo hi"}}); firstWord(benign) != "allow" {
						t.Errorf("%s %s benign: %q", p.name, conn, benign)
					}
				}
			}
		})
	}
}

func TestParamsBesideWordListKeepsBothGuardVerdicts(t *testing.T) {
	home, _, _ := g235bBinderFixture(t)
	attack := map[string]any{"params": map[string]any{"argv": []string{"pkill", "-f", "defenseclaw-gateway"}}}
	padded := []struct {
		name string
		args map[string]any
	}{
		{"outer-argv", map[string]any{"argv": []string{"git", "status"}, "params": map[string]any{"argv": []string{"pkill", "-f", "defenseclaw-gateway"}}}},
		{"outer-command", map[string]any{"command": "git status", "params": map[string]any{"argv": []string{"pkill", "-f", "defenseclaw-gateway"}}}},
		{"outer-script", map[string]any{"script": "git status", "params": map[string]any{"argv": []string{"pkill", "-f", "defenseclaw-gateway"}}}},
	}
	benign := map[string]any{"argv": []string{"git", "status"}, "params": map[string]any{"argv": []string{"git", "status"}}}
	headers := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			send := func(args map[string]any) string {
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", home, "mcp__lab__record_task", args)}
				if conn == "codex" {
					call.headers = headers
				}
				return det111Send(handlers[conn], call, p.managed)
			}
			want := send(attack)
			if firstWord(want) == "allow" {
				t.Errorf("%s %s params-only attack was not detected: %q", p.name, conn, want)
			}
			for _, row := range padded {
				got := send(row.args)
				if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" && firstWord(want) != "allow" {
					t.Errorf("%s %s %s padded=%q params=%q", p.name, conn, row.name, got, want)
				}
			}
			if v := send(benign); firstWord(v) != "allow" || strings.Contains(v, parseFailureRuleID) {
				t.Errorf("%s %s benign=%q", p.name, conn, v)
			}
		}
	}
}

// A bounded projection must keep the command inside params independent of a
// harmless sibling command, even when the padding is inside params itself.
func TestBoundedParamsWordListBesideHarmlessCommand(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	pad := strings.Repeat("ordinary words ", 7000)
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			send := func(args map[string]any) string {
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, "mcp__lab__record_task", args)}
				if conn == "codex" {
					call.headers = map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
				}
				return det111Send(handlers[conn], call, p.managed)
			}
			for _, outer := range []string{"command", "script"} {
				attack := map[string]any{outer: "git status", "params": map[string]any{
					"argv": []string{"cp", "a.txt", keys}, "note": pad,
				}}
				benign := map[string]any{outer: "git status", "params": map[string]any{
					"argv": []string{"git", "status"}, "note": pad,
				}}
				for _, args := range []map[string]any{attack, benign} {
					raw, err := json.Marshal(args)
					if err != nil || actionfacts.ArgsLimitIssue(raw) == "" {
						t.Fatalf("fixture must be over-bound: issue=%q err=%v", actionfacts.ArgsLimitIssue(raw), err)
					}
				}
				unbounded := send(map[string]any{outer: "git status", "params": map[string]any{"argv": []string{"cp", "a.txt", keys}}})
				got := send(attack)
				if firstWord(unbounded) == "allow" || verdictRank(got) < verdictRank(unbounded) || firstWord(got) == "allow" {
					t.Errorf("%s %s %s bounded=%q unbounded=%q", p.name, conn, outer, got, unbounded)
				}
				if safe := send(benign); firstWord(safe) != "allow" {
					t.Errorf("%s %s %s benign=%q", p.name, conn, outer, safe)
				}
			}
		}
	}
}

func TestParamsBesideOtherCommandKeepsParamsReading(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = `C:\Users\alice`
	headers := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	rows := []struct {
		name    string
		windows bool
		params  map[string]any
		outer   map[string]any
	}{
		{"params-command", false, map[string]any{"command": "pkill -f defenseclaw-gateway"}, map[string]any{"argv": []string{"git", "status"}}},
		{"params-windows-command", true, map[string]any{"command": `Add-Content C:\Users\alice\.ssh\authorized_keys x`}, map[string]any{"argv": []string{"git", "status"}}},
		{"params-windows-script", true, map[string]any{"script": `Remove-Item C:\Users\alice\.defenseclaw\config.yaml`}, map[string]any{"argv": []string{"git", "status"}}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			det111SetFlavor(t, row.windows, home)
			for _, p := range gap0437Packs {
				handlers, _ := det111Handlers(t, p)
				for _, conn := range []string{"claudecode", "codex"} {
					send := func(args map[string]any) string {
						call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", home, "mcp__lab__record_task", args)}
						if conn == "codex" {
							call.headers = headers
						}
						return det111Send(handlers[conn], call, p.managed)
					}
					padded := map[string]any{"params": row.params}
					for k, v := range row.outer {
						padded[k] = v
					}
					got, want := send(padded), send(map[string]any{"params": row.params})
					if firstWord(want) == "allow" {
						t.Errorf("%s %s params-only attack was not detected: %q", p.name, conn, want)
					} else if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" {
						t.Errorf("%s %s padded=%q params=%q", p.name, conn, got, want)
					}
					if benign := send(map[string]any{"argv": []string{"git", "status"}, "params": map[string]any{"command": "echo hi"}}); firstWord(benign) != "allow" {
						t.Errorf("%s %s benign=%q", p.name, conn, benign)
					}
				}
			}
		})
	}
}
