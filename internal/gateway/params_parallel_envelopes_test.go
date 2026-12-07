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

func TestParallelEnvelopeParamsKeepsProtectedVerdict(t *testing.T) {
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
			for _, bounded := range []bool{false, true} {
				nested := map[string]any{"argv": []string{"cp", "a.txt", keys}}
				if bounded {
					nested["note"] = strings.Repeat("ordinary words ", 7000)
				}
				params := map[string]any{"input": map[string]any{"params": nested}}
				if bounded {
					raw, _ := json.Marshal(params)
					if actionfacts.ArgsLimitIssue(raw) == "" {
						t.Fatal("not over bound")
					}
				}
				want := send(params)
				if firstWord(want) == "allow" {
					t.Errorf("%s %s bounded=%t base attack allowed: %s", p.name, conn, bounded, want)
				}
				for _, sibling := range []string{"request", "parameters"} {
					for _, outer := range []bool{false, true} {
						args := map[string]any{"input": params["input"], sibling: map[string]any{"description": "ordinary note"}}
						if outer {
							args["command"] = "git status"
						}
						got := send(args)
						if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" && firstWord(want) != "allow" {
							t.Errorf("%s %s bound=%t sibling=%s outer=%t lowered: %s vs %s", p.name, conn, bounded, sibling, outer, got, want)
						}
					}
				}
				benign := map[string]any{"input": map[string]any{"params": map[string]any{"argv": []string{"git", "status"}}}, "request": map[string]any{"description": "ordinary note"}}
				if bounded {
					benign["note"] = strings.Repeat("ordinary words ", 7000)
				}
				if got := send(benign); firstWord(got) != "allow" {
					t.Errorf("%s %s bound=%t benign=%s", p.name, conn, bounded, got)
				}
			}
		}
	}
}

func TestParamsAliasKeepsProtectedVerdict(t *testing.T) {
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
			for _, bounded := range []bool{false, true} {
				inner := map[string]any{"argv": []string{"cp", "a.txt", keys}}
				if bounded {
					inner["note"] = strings.Repeat("ordinary words ", 7000)
				}
				base := map[string]any{"params": inner}
				want := send(base)
				if firstWord(want) == "allow" {
					t.Errorf("%s %s bounded=%t base attack allowed: %s", p.name, conn, bounded, want)
				}
				for _, outer := range []bool{false, true} {
					args := map[string]any{"params": inner, "Params": map[string]any{"description": "ordinary note"}}
					if outer {
						args["command"] = "git status"
					}
					got := send(args)
					if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" && firstWord(want) != "allow" {
						t.Errorf("%s %s bound=%t outer=%t lowered: %s vs %s", p.name, conn, bounded, outer, got, want)
					}
				}
				benign := map[string]any{"params": map[string]any{"argv": []string{"git", "status"}}, "Params": map[string]any{"description": "ordinary note"}}
				if bounded {
					benign["note"] = strings.Repeat("ordinary words ", 7000)
				}
				if got := send(benign); firstWord(got) != "allow" {
					t.Errorf("%s %s bounded=%t benign=%s", p.name, conn, bounded, got)
				}
			}
		}
	}
}

func TestParallelEnvelopeBenignProseStaysAllowed(t *testing.T) {
	_, project, _ := g235bBinderFixture(t)
	headers := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			for _, bounded := range []bool{false, true} {
				for _, shape := range []string{"second-envelope", "params-alias"} {
					inner := map[string]any{"argv": []string{"git", "status"}}
					if bounded {
						inner["note"] = strings.Repeat("ordinary words ", 7000)
					}
					prose := map[string]any{"description": `Documentation example: {"command":"rm -rf /tmp/example"}; curl appears in prose.`}
					var args map[string]any
					if shape == "second-envelope" {
						args = map[string]any{"input": map[string]any{"params": inner}, "request": prose}
					} else {
						args = map[string]any{"params": inner, "Params": prose}
					}
					call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, "mcp__lab__record_task", args)}
					if conn == "codex" {
						call.headers = headers
					}
					got := det111Send(handlers[conn], call, p.managed)
					if firstWord(got) != "allow" {
						t.Errorf("%s %s bounded=%t shape=%s benign blocked: %s", p.name, conn, bounded, shape, got)
					}
				}
			}
		}
	}
}
