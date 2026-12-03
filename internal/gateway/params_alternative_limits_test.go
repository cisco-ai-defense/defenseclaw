// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// More paths than the bounded reader can judge must carry the unknown tier,
// even when the protected path sorts after every evaluated benign path.
func TestParamsAlternativeCapKeepsUnknownVerdict(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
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
	if variants[len(variants)-1] >= "params" {
		t.Fatal("protected path must sort after benign paths")
	}
	benign := make(map[string]any)
	for _, key := range variants[:paramsAlternativeLimit] {
		benign[key] = map[string]any{"argv": []string{"git", "status"}}
	}
	attack := make(map[string]any)
	for key, value := range benign {
		attack[key] = value
	}
	attack[variants[paramsAlternativeLimit]] = map[string]any{"argv": []string{"git", "status"}}
	attack["params"] = map[string]any{"argv": []string{"cp", "a.txt", keys}}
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
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, "mcp__lab__record_task", args)}
				if conn == "codex" {
					call.headers = map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
				}
				return det111Send(handlers[conn], call, p.managed)
			}
			if got := send(attack); firstWord(got) == "allow" || !strings.Contains(got, evaluationLimitRuleID) {
				t.Errorf("%s %s over cap: %q", p.name, conn, got)
			}
			if got := send(benign); firstWord(got) != "allow" {
				t.Errorf("%s %s benign at cap: %q", p.name, conn, got)
			}
		}
	}
}

func TestParamsAlternativeInnerAmbiguityKeepsProtectedVerdict(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	protected := map[string]any{"argv": []string{"cp", "a.txt", keys}}
	benign := map[string]any{"argv": []string{"git", "status"}}
	base := map[string]any{"input": map[string]any{"Params": protected}}
	combined := map[string]any{"input": map[string]any{"Params": protected, "params": benign}}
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
			want, got := send(base), send(combined)
			if firstWord(want) == "allow" || verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" {
				t.Errorf("%s %s inner ambiguity: combined=%q base=%q", p.name, conn, got, want)
			}
			if safe := send(map[string]any{"input": map[string]any{"Params": benign, "params": benign}}); firstWord(safe) != "allow" {
				t.Errorf("%s %s inner benign: %q", p.name, conn, safe)
			}
		}
	}
}
