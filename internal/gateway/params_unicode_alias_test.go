// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUnicodeParamsLookalikesDoNotChangeReadings(t *testing.T) {
	const alias = "param\u017f"
	if !strings.EqualFold(alias, "params") || strings.ToLower(alias) == "params" {
		t.Fatal("not the intended reader near-miss")
	}
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	headers := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			send := func(args map[string]any) string {
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, "mcp__lab__record_task", args)}
				if conn == "codex" {
					call.headers = headers
				}
				return det111Send(handlers[conn], call, p.managed)
			}
			benign := map[string]any{"params": map[string]any{"argv": []string{"git", "status"}}}
			baseline := send(benign)
			if firstWord(baseline) != "allow" {
				t.Fatalf("baseline %s %s: %s", p.name, conn, baseline)
			}
			benign[alias] = map[string]any{"argv": []string{"cp", "a.txt", keys}}
			got := send(benign)
			if got != baseline {
				t.Errorf("Unicode lookalike changed actual params reading: %s vs %s", got, baseline)
			}
			attack := map[string]any{"params": map[string]any{"argv": []string{"cp", "a.txt", keys}}}
			want := send(attack)
			attack[alias] = map[string]any{"description": "ordinary note"}
			received := send(attack)
			if verdictRank(received) < verdictRank(want) {
				t.Errorf("Unicode lookalike lowered actual attack: %s vs %s", received, want)
			}
			many := map[string]any{"params": map[string]any{"argv": []string{"git", "status"}}}
			for mask := 0; mask < 18; mask++ {
				stem := []byte("param")
				for i := range stem {
					if mask&(1<<i) != 0 {
						stem[i] -= 'a' - 'A'
					}
				}
				many[string(stem)+"\u017f"] = map[string]any{"description": "ordinary note"}
			}
			broad := send(many)
			if broad != baseline {
				t.Errorf("Unicode lookalikes changed actual params reading: %s vs %s", broad, baseline)
			}
		}
	}
}
