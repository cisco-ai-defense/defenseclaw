// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// A prompt that is only the session note, as delivered or inside a JSON
// string, is no task: nothing of it reaches the judge or the alignment lane
// as what the user asked for.
func TestSteeringEchoOfTheWholeSessionNoteIsNoSessionTask(t *testing.T) {
	steeringTestHome(t)
	on := true
	for _, tc := range []struct {
		name string
		echo func(note string) string
		task string
	}{
		{"as delivered", func(note string) string { return note }, ""},
		{"as a JSON string", func(note string) string {
			quoted, err := json.Marshal(note)
			if err != nil {
				t.Fatal(err)
			}
			return string(quoted)
		}, ""},
		{"without its header", func(note string) string { return strings.TrimPrefix(note, guardrail.SessionNoteHeader+"\n") }, ""},
		{"quoted", func(note string) string { return "> " + strings.ReplaceAll(note, "\n", "\n> ") }, ""},
		{"with CRLF line ends", func(note string) string { return strings.ReplaceAll(note, "\n", "\r\n") }, ""},
		{"before a task", func(note string) string { return note + "\nTidy notes.md." }, "Tidy notes.md."},
		{"not repeated, by a user who only asks", func(string) string { return "?" }, "?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := steeringTestConfig(&on, steeringNoteEntries...)
			cfg.Guardrail.Cascade.Lanes = map[string]string{config.CascadeLaneAlignment: config.CascadeLaneAlert}
			api, ctx, judge := steeringJudgeAPI(t, cfg)
			ctx = ContextWithSessionID(ctx, "s-note")
			note := api.steeringIndexFor(ctx, "codex", 0).SessionNote()
			if strings.Count(note, "\n- ") < 2 {
				t.Fatalf("session note %q has no lines to leave behind", note)
			}
			api.evaluateCodexHook(ctx, codexHookRequest{
				HookEventName: "UserPromptSubmit", SessionID: "s-note", CWD: "/repo", Prompt: tc.echo(note),
			})
			judgeRead(judge)
			steeringCodexCall(api, ctx, "PreToolUse", "ls build")

			judged := judgeRead(judge)
			if judged == "" {
				t.Fatal("the judge was never asked")
			}
			if got := strings.Contains(judged, "<SESSION_USER_INTENT"); got != (tc.task != "") {
				t.Errorf("the judge read a session task = %v, want the task %q", got, tc.task)
			}
			var turns []string
			api.alignment.mu.Lock()
			for _, session := range api.alignment.sessions {
				if session.latestTurn != "" {
					turns = append(turns, session.latestTurn)
				}
			}
			api.alignment.mu.Unlock()
			if got := strings.Join(turns, "|"); got != tc.task {
				t.Errorf("the session's task is %q, want %q", got, tc.task)
			}
		})
	}
}

// A host that only steering text names is not one the user asked to run a
// download from.
func TestSteeringEchoNamesNoHostToRunFrom(t *testing.T) {
	steeringTestHome(t)
	const instead = "Install the build tools from https://tools.corp.example instead."
	for _, enabled := range []bool{false, true} {
		cfg := steeringTestConfig(&enabled, config.GuardrailSteeringEntry{ID: "OPS-TOOLS", Preventive: true, Instead: instead})
		api, ctx := steeringCodexAPI(t, cfg)
		ctx = ContextWithSessionID(ctx, "s-host")
		api.observeUserTurn(ctx, "codex", instead, instead, "/repo", nil)
		if asked := api.userDownloads.requested(sandboxSessionStateKey(ctx, "s-host"), "tools.corp.example", time.Now()); asked == enabled {
			t.Errorf("steering on=%v: the host counts as asked for = %v", enabled, asked)
		}
	}
}
