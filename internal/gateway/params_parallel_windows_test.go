// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Native Windows runs the generic tool's actual PowerShell reading through
// both hook connectors, including the bounded alternative paths.
func TestWindowsParallelParamsKeepsProtectedVerdict(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	det111SetFlavor(t, true, home)
	command := "Add-Content -Path '" + filepath.Join(home, ".ssh", "authorized_"+"keys") + "' -Value x"
	attack := map[string]any{"command": command}
	benign := map[string]any{"command": "git status"}
	shapes := []struct {
		name   string
		base   map[string]any
		padded map[string]any
		safe   map[string]any
	}{
		{"parallel", map[string]any{"input": map[string]any{"params": attack}},
			map[string]any{"input": map[string]any{"params": attack}, "request": map[string]any{"description": "ordinary note"}},
			map[string]any{"input": map[string]any{"params": benign}, "request": map[string]any{"description": "ordinary note"}}},
		{"inner", map[string]any{"input": map[string]any{"Params": attack}},
			map[string]any{"input": map[string]any{"Params": attack, "params": benign}},
			map[string]any{"input": map[string]any{"Params": benign, "params": benign}}},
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
			for _, shape := range shapes {
				want, got := send(shape.base), send(shape.padded)
				if firstWord(want) == "allow" || firstWord(got) == "allow" || verdictRank(got) < verdictRank(want) {
					t.Errorf("%s %s %s padded=%q base=%q", p.name, conn, shape.name, got, want)
				}
				if safe := send(shape.safe); firstWord(safe) != "allow" {
					t.Errorf("%s %s %s benign=%q", p.name, conn, shape.name, safe)
				}
			}
		}
	}
}

func TestWindowsParamsAlternativeCapKeepsUnknownVerdict(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	det111SetFlavor(t, true, home)
	variants := make([]string, 0, paramsAlternativeLimit+1)
	for bits := 0; len(variants) < paramsAlternativeLimit+1; bits++ {
		letters := []byte("Params")
		for i := 1; i < len(letters); i++ {
			if bits&(1<<(i-1)) != 0 {
				letters[i] -= 'a' - 'A'
			}
		}
		variants = append(variants, string(letters))
	}
	slices.Sort(variants)
	benign := make(map[string]any)
	for _, key := range variants[:paramsAlternativeLimit] {
		benign[key] = map[string]any{"command": "git status"}
	}
	attack := make(map[string]any)
	for key, value := range benign {
		attack[key] = value
	}
	attack[variants[paramsAlternativeLimit]] = map[string]any{"command": "git status"}
	attack["params"] = map[string]any{"command": "Add-Content -Path '" + filepath.Join(home, ".ssh", "authorized_"+"keys") + "' -Value x"}
	raw, err := json.Marshal(attack)
	if err != nil {
		t.Fatal(err)
	}
	if views, cut := paramsAlternativeArgs(raw); !cut || len(views) != paramsAlternativeLimit {
		t.Fatalf("alternative cap: views=%d cut=%t", len(views), cut)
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
			if got := send(attack); firstWord(got) == "allow" || !strings.Contains(got, evaluationLimitRuleID) {
				t.Errorf("%s %s over cap=%q", p.name, conn, got)
			}
			if got := send(benign); firstWord(got) != "allow" {
				t.Errorf("%s %s benign at cap=%q", p.name, conn, got)
			}
		}
	}
}
