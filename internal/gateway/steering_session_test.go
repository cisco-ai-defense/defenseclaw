// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// A session is told once per connector and purpose, until it ends or stays
// idle past steeringSessionIdle; a request without a session ID is told
// every time.
func TestSteeringSessionTrackerTellsEachSessionOnce(t *testing.T) {
	var tracker steeringSessionTracker
	now := time.Unix(1_800_000_000, 0)
	first := func(connector, session string, at time.Time) bool {
		return tracker.first(connector, session, steerSessionNote, at)
	}
	if !first("codex", "s1", now) || first("codex", "s1", now.Add(time.Minute)) {
		t.Fatal("a session was not told exactly once")
	}
	if !first("claudecode", "s1", now) || !first("codex", "s2", now) {
		t.Fatal("another connector or session was not told")
	}
	if !first("codex", "", now) || !first("codex", "", now.Add(time.Minute)) {
		t.Fatal("a request without a session ID was not told every time")
	}
	tracker.end("codex", "s1")
	if !first("codex", "s1", now.Add(2*time.Minute)) {
		t.Fatal("a session that ended and started again was not told")
	}
	if first("claudecode", "s1", now.Add(2*time.Minute)) {
		t.Fatal("ending one connector's session forgot another's")
	}
	if first("codex", "s2", now.Add(steeringSessionIdle-time.Second)) || !first("codex", "s2", now.Add(steeringSessionIdle)) {
		t.Fatal("a session was not told again exactly when its idle window passed")
	}
}

// A full tracker forgets the sessions told longest ago, never one it just
// told, and never grows past steeringSessionMax.
func TestSteeringSessionTrackerStaysBounded(t *testing.T) {
	var tracker steeringSessionTracker
	now := time.Unix(1_800_000_000, 0)
	for i := range steeringSessionMax + 10 {
		tracker.first("codex", fmt.Sprintf("s%d", i), steerSessionNote, now.Add(time.Duration(i)*time.Second))
	}
	if len(tracker.told) > steeringSessionMax {
		t.Fatalf("tracker holds %d sessions, more than %d", len(tracker.told), steeringSessionMax)
	}
	later := now.Add(time.Duration(steeringSessionMax+10) * time.Second)
	if tracker.first("codex", fmt.Sprintf("s%d", steeringSessionMax+9), steerSessionNote, later) {
		t.Fatal("the session told last was forgotten")
	}
	if !tracker.first("codex", "s0", steerSessionNote, later) {
		t.Fatal("the session told first was kept while the tracker was full")
	}
}

// steeringSessionHook sends connector's lifecycle event for session through
// the hook endpoint and returns the agent-facing answer.
func steeringSessionHook(t *testing.T, api *APIServer, ctx context.Context, connector, event, session string) map[string]interface{} {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"session_id": session, "hook_event_name": event, "cwd": "/repo", "source": "startup"})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/"+connector+"/hook", bytes.NewReader(body)).WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-DefenseClaw-Hook-Event", event)
	request.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
	reply := httptest.NewRecorder()
	api.handleAgentHook(connector).ServeHTTP(reply, request)
	var resp map[string]interface{}
	if err := json.Unmarshal(reply.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %d %s: %v", reply.Code, reply.Body.String(), err)
	}
	out, _ := resp[map[string]string{"codex": "codex_output", "claudecode": "claude_code_output"}[connector]].(map[string]interface{})
	return out
}

// modelContextOf is the SessionStart text of out that only the model reads.
func modelContextOf(out map[string]interface{}) string {
	specific, _ := out["hookSpecificOutput"].(map[string]interface{})
	text, _ := specific["additionalContext"].(string)
	return text
}

// steeringNoteLine is the session-note line of the built-in entry id.
func steeringNoteLine(t *testing.T, id string) string {
	t.Helper()
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range pack.Steering.Entries {
		if entry.ID == id {
			return "- " + cmp.Or(entry.Note, entry.Instead)
		}
	}
	t.Fatalf("no built-in entry %s", id)
	return ""
}

// The session note reaches the model of a Codex or Claude Code session once:
// on its first SessionStart, never in what the person sees, and again only
// after the session ends. With steering off no session gets it.
func TestSessionNoteReachesTheModelOncePerSession(t *testing.T) {
	steeringTestHome(t)
	on, off := true, false
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			cfg := steeringTestConfig(&on)
			if connector == "claudecode" {
				cfg = steeringClaudeCodeConfig(&on)
			}
			api, ctx := steeringAPI(t, cfg, connector)
			api.health = NewSidecarHealth()
			start := func(session string) map[string]interface{} {
				return steeringSessionHook(t, api, ctx, connector, "SessionStart", session)
			}
			first := start("s1")
			if note := modelContextOf(first); !strings.HasPrefix(note, guardrail.SessionNoteHeader) {
				t.Fatalf("first SessionStart model context = %q, want the session note", note)
			}
			if shown, _ := first["systemMessage"].(string); strings.Contains(shown, guardrail.SessionNoteHeader) {
				t.Fatalf("the person was shown the session note: %q", shown)
			}
			if again := modelContextOf(start("s1")); strings.Contains(again, guardrail.SessionNoteHeader) {
				t.Fatalf("second SessionStart of the session carried the note again: %q", again)
			}
			if other := modelContextOf(start("s2")); !strings.HasPrefix(other, guardrail.SessionNoteHeader) {
				t.Fatalf("another session got no note: %q", other)
			}
			steeringSessionHook(t, api, ctx, connector, "SessionEnd", "s1")
			if restarted := modelContextOf(start("s1")); !strings.HasPrefix(restarted, guardrail.SessionNoteHeader) {
				t.Fatalf("a session that ended and started again got no note: %q", restarted)
			}

			cfg.Guardrail.Rules.SteeringEnabled = &off
			offAPI, offCtx := steeringAPI(t, cfg, connector)
			offAPI.health = NewSidecarHealth()
			if got := modelContextOf(steeringSessionHook(t, offAPI, offCtx, connector, "SessionStart", "s1")); strings.Contains(got, guardrail.SessionNoteHeader) {
				t.Fatalf("steering off, the session got the note: %q", got)
			}
		})
	}
}

// The note lists an entry only where one of its rules blocks on that
// connector under its configuration, or asks approval on a connector that
// can ask; advice lines always go in.
func TestSessionNoteListsWhatStopsOnTheConnector(t *testing.T) {
	steeringTestHome(t)
	on := true
	deleteLine := steeringNoteLine(t, "STEER-RECURSIVE-DELETE")     // a CRITICAL rule
	permissionLine := steeringNoteLine(t, "STEER-WIDE-PERMISSIONS") // HIGH rules only
	adviceLine := steeringNoteLine(t, "STEER-NAMED-SCOPE")
	cases := []struct {
		name, connector string
		configure       func(*config.Config)
		want, dropped   []string
	}{
		{"default levels block CRITICAL only", "codex", func(*config.Config) {},
			[]string{deleteLine, guardrail.SessionNoteFooter, adviceLine, guardrail.SessionNoteAdviceFooter}, []string{permissionLine}},
		{"block_at HIGH", "codex", func(cfg *config.Config) { cfg.Guardrail.BlockAt = "HIGH" },
			[]string{deleteLine, permissionLine}, nil},
		{"Codex cannot ask", "codex", func(cfg *config.Config) { cfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"} },
			[]string{deleteLine}, []string{permissionLine}},
		{"Claude Code asks", "claudecode", func(cfg *config.Config) { cfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"} },
			[]string{deleteLine, permissionLine}, nil},
		{"observe mode", "codex", func(cfg *config.Config) { cfg.Guardrail.Mode = "observe" },
			[]string{adviceLine, guardrail.SessionNoteAdviceFooter}, []string{deleteLine, guardrail.SessionNoteFooter}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := steeringTestConfig(&on)
			if tc.connector == "claudecode" {
				cfg = steeringClaudeCodeConfig(&on)
			}
			tc.configure(cfg)
			api, ctx := steeringAPI(t, cfg, tc.connector)
			api.health = NewSidecarHealth()
			note := modelContextOf(steeringSessionHook(t, api, ctx, tc.connector, "SessionStart", "s1"))
			lines := strings.Split(note, "\n")
			for _, want := range tc.want {
				if !slices.Contains(lines, want) {
					t.Errorf("note lacks %q:\n%s", want, note)
				}
			}
			for _, gone := range tc.dropped {
				if slices.Contains(lines, gone) {
					t.Errorf("note carries %q:\n%s", gone, note)
				}
			}
		})
	}
}

// A Codex SessionStart answer the gateway renders again, here to add a setup
// warning for the person, keeps the note for the model.
func TestSessionNoteSurvivesTheSetupWarning(t *testing.T) {
	steeringTestHome(t)
	on := true
	api, ctx := steeringCodexAPI(t, steeringTestConfig(&on))
	api.health = NewSidecarHealth()
	api.health.beginConnectorSetup([]string{"codex"})
	out := steeringSessionHook(t, api, ctx, "codex", "SessionStart", "s1")
	if shown, _ := out["systemMessage"].(string); !strings.Contains(shown, "setup is pending") {
		t.Fatalf("control: no setup warning shown, so the answer was not rendered again: %v", out)
	}
	if note := modelContextOf(out); !strings.HasPrefix(note, guardrail.SessionNoteHeader) {
		t.Fatalf("the setup warning dropped the session note: %v", out)
	}
}
