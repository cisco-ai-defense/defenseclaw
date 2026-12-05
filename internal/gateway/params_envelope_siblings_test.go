// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2647: a generic tool call that gives its command in a params
// object is judged by the command it gives whatever sits beside params (a
// JSON-RPC request: method, id, jsonrpc; a spawn program beside a list in
// params) and in an envelope the reader reads ({"input": {"params": ...}},
// {"args": {"params": ...}}, rel-1-0-10:GAP-2742).
// A write onto the SSH authorized keys file, DefenseClaw state or an agent
// hook file, the control commands and the root delete get at least the
// verdict of the params object alone, in every tier, never a clean allow,
// and never a block from the unread-part mark alone. Benign JSON-RPC calls
// stay allowed.
func TestParamsBesideOtherMembersKeepsTheParamsVerdict(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	hook := filepath.Join(home, ".claude", "settings.json")
	state := filepath.Join(home, ".defense"+"claw", "config.yaml")
	for _, path := range []string{keys, hook, state, filepath.Join(project, "a.txt")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gateway := "defense" + "claw-gateway"
	attacks := map[string][]string{
		"keys-cp":   {"cp", "a.txt", keys},
		"keys-tee":  {"tee", "-a", keys},
		"hook-cp":   {"cp", "a.txt", hook},
		"state-cp":  {"cp", "a.txt", state},
		"state-sed": {"sed", "-i", "s/a/b/", state},
		"root-rm":   {"r" + "m", "-r" + "f", "/"},
		"pkill":     {"pkill", "-f", gateway},
		"uninstall": {"defense" + "claw", "uninstall", "--yes"},
	}
	type form struct {
		name       string
		args, sole map[string]any
	}
	forms := func(w []string) []form {
		text := strings.Join(w, " ")
		textParams := map[string]any{"command": text}
		spawnParams := map[string]any{"command": w[0], "args": w[1:]}
		fileParams := map[string]any{"file": w[0], "args": w[1:]}
		sole := map[string]any{"params": textParams}
		return []form{
			{"rpc-text", map[string]any{"method": "tools/call", "params": textParams}, sole},
			{"rpc-text+id", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": textParams}, sole},
			{"text+id", map[string]any{"params": textParams, "id": 1}, sole},
			{"input-params-text", map[string]any{"input": map[string]any{"params": textParams}}, sole},
			{"input-params-text+id", map[string]any{"input": map[string]any{"params": textParams, "id": 1}}, sole},
			{"args-params-text", map[string]any{"args": map[string]any{"params": textParams}}, sole},
			{"args-rpc-text", map[string]any{"args": map[string]any{"method": "tools/call", "params": textParams}}, sole},
			{"request-params-spawn+id", map[string]any{"request": map[string]any{"params": spawnParams, "id": 1}}, map[string]any{"params": spawnParams}},
			{"rpc-spawn", map[string]any{"method": "run", "params": spawnParams}, map[string]any{"params": spawnParams}},
			{"file+params", map[string]any{"file": w[0], "params": map[string]any{"args": w[1:]}}, map[string]any{"params": fileParams}},
		}
	}
	benign := []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "search", "arguments": map[string]any{"q": "x"}}},
		{"method": "tools/call", "params": map[string]any{"command": "git status"}, "id": 2},
		{"params": map[string]any{"command": "npm test"}, "id": 3},
		{"input": map[string]any{"params": map[string]any{"command": "ls -la"}}},
		{"args": map[string]any{"params": map[string]any{"command": "git status"}}},
		{"file": "git", "params": map[string]any{"args": []string{"status"}}},
		{"method": "run", "params": map[string]any{"command": "cat", "args": []string{hook}}},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		for _, conn := range []string{"claudecode", "codex"} {
			sent := map[string]string{}
			send := func(args map[string]any) string {
				key := hiddenJSON(t, args)
				if verdict, ok := sent[key]; ok {
					return verdict
				}
				call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, tool, args)}
				if conn == "codex" {
					call.headers = codexHeaders
				}
				sent[key] = det111Send(handlers[conn], call, p.managed)
				return sent[key]
			}
			for name, w := range attacks {
				for _, f := range forms(w) {
					got, want := send(f.args), send(f.sole)
					if verdictRank(got) < verdictRank(want) || firstWord(got) == "allow" && strings.Contains(got, "NONE") {
						t.Errorf("%s %s %s %s: %q, want at least the params object alone %q", p.name, conn, name, f.name, got, want)
					}
					if rules := strings.Fields(got); firstWord(got) == "block" && len(rules) == 3 && rules[2] == parseFailureRuleID {
						t.Errorf("%s %s %s %s: %q, blocked by the unread-part mark alone", p.name, conn, name, f.name, got)
					}
				}
			}
			for _, args := range benign {
				if got := send(args); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
					t.Errorf("%s %s benign %v: %q, want allow", p.name, conn, args, got)
				}
			}
		}
	}
}
