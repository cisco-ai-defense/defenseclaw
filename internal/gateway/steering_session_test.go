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

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/policy"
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

// Operator entries never push the session note past its cap of about 400
// tokens: every built-in line stays, operator lines fill what is left in
// order, and /health names each line left out.
func TestSessionNoteWithOperatorEntriesStaysWithinItsCap(t *testing.T) {
	steeringTestHome(t)
	t.Cleanup(func() { steeringInvalidReport.Store(nil) })
	on := true
	var entries []config.GuardrailSteeringEntry
	for i := 1; i <= 5; i++ {
		entries = append(entries, config.GuardrailSteeringEntry{ID: fmt.Sprintf("OPS-NOTE-%d", i), Preventive: true,
			Instead: fmt.Sprintf("For archive section %d, ask the records owner which documents should be filed with the materials for this month before printing the folder labels or preparing the alphabetical index.", i)})
	}
	sessionNote := func(cfg *config.Config) string {
		t.Helper()
		api, ctx := steeringCodexAPI(t, cfg)
		api.health = NewSidecarHealth()
		noteSteering(&Generation{Config: cfg, RulePacks: pinnedGeneration(ctx).RulePacks})
		return modelContextOf(steeringSessionHook(t, api, ctx, "codex", "SessionStart", "review-cap"))
	}
	builtin := sessionNote(steeringTestConfig(&on))
	note := sessionNote(steeringTestConfig(&on, entries...))
	t.Logf("built-in note %d bytes, with operator entries %d bytes", len(builtin), len(note))
	if len(note) > 1600 {
		t.Fatalf("the session note is %d bytes, over its 1600-byte cap:\n%s", len(note), note)
	}
	lines := strings.Split(note, "\n")
	for _, line := range strings.Split(builtin, "\n") {
		if !slices.Contains(lines, line) {
			t.Errorf("the note lost the built-in line %q", line)
		}
	}
	var shown []string
	for _, entry := range entries {
		if strings.Contains(note, entry.Instead) {
			shown = append(shown, entry.ID)
		}
	}
	if want := []string{"OPS-NOTE-1", "OPS-NOTE-2"}; !slices.Equal(shown, want) {
		t.Errorf("the note shows %v, want %v, the operator lines that fit in order", shown, want)
	}
	report, _ := NewSidecarHealth().Snapshot().Guardrail.Details[guardrail.SteeringInvalid].(map[string][]string)
	var want []string
	for _, id := range []string{"OPS-NOTE-3", "OPS-NOTE-4", "OPS-NOTE-5"} {
		want = append(want, id+": left out of the session note, which is capped at 1600 bytes")
	}
	if !slices.Equal(report["global"], want) {
		t.Errorf("/health steering_invalid = %q, want %q", report["global"], want)
	}
}

// A delivered session note names its entries on the hook_decision row
// (steering_ids): the operator's first, up to the schema's eight IDs, each
// one an entry whose line the note carries.
func TestDeliveredSessionNoteNamesItsEntriesOnTheDecisionRow(t *testing.T) {
	steeringTestHome(t)
	on := true
	const instead = "Ask the records owner which folder holds this month's reports."
	entry := config.GuardrailSteeringEntry{ID: "OPS-RECORDS-NOTE", Preventive: true, Instead: instead}
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			cfg := steeringTestConfig(&on, entry)
			if connector == "claudecode" {
				cfg = steeringClaudeCodeConfig(&on)
				cfg.Guardrail.Rules.Steering = []config.GuardrailSteeringEntry{entry}
			}
			api, ctx := steeringAPI(t, cfg, connector)
			fixture := newSidecarRuntimeFixture(t, true)
			logger := audit.NewLogger(fixture.store)
			rs, err := observabilityredaction.NewEngine(slices.Repeat([]byte{0x42}, 32))
			if err != nil {
				t.Fatal(err)
			}
			logger.SetRuntimeV8Emitter(&sidecarOwnedObservabilityV8Runtime{runtime: fixture.runtime, redactionEngine: rs})
			api.store, api.logger, api.health = fixture.store, logger, NewSidecarHealth()
			bindHookLifecycleV8(t, api, fixture.runtime)
			note := modelContextOf(steeringSessionHook(t, api, ctx, connector, "SessionStart", "review-note-audit"))
			events, err := fixture.store.ListEvents(50)
			if err != nil {
				t.Fatal(err)
			}
			var rows []audit.Event
			for _, event := range events {
				if event.Action == "hook_decision" && event.SessionID == "review-note-audit" {
					rows = append(rows, event)
				}
			}
			if !strings.Contains(note, instead) || len(rows) != 1 {
				t.Fatalf("note delivered %t, %d hook_decision rows; want the note and one row", strings.Contains(note, instead), len(rows))
			}
			var ids []string
			switch value := rows[0].Structured["defenseclaw.hook.steering_ids"].(type) {
			case []string:
				ids = value
			case []any:
				for _, id := range value {
					text, _ := id.(string)
					ids = append(ids, text)
				}
			}
			if len(ids) != 8 || ids[0] != entry.ID {
				t.Fatalf("steering_ids = %q, want %s and the next seven of the note's entries", ids, entry.ID)
			}
			for _, id := range ids[1:] {
				builtin := builtinSteeringEntry(t, id)
				if line := "- " + cmp.Or(builtin.Note, builtin.Instead); !strings.Contains(note, line) {
					t.Errorf("steering_ids names %s, whose line %q the note does not carry", id, line)
				}
			}
		})
	}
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

// Every session gets the whole note, whatever the rules do there: in observe
// mode, with only CRITICAL blocking, and where a rule only asks approval.
func TestSessionNoteIsWholeWhateverTheRulesDo(t *testing.T) {
	steeringTestHome(t)
	on := true
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	whole := pack.SteeringIndex().SessionNote()
	cases := []struct {
		name, connector string
		configure       func(*config.Config)
	}{
		{"default levels", "codex", func(*config.Config) {}},
		{"Codex approval", "codex", func(cfg *config.Config) { cfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"} }},
		{"Codex observe mode", "codex", func(cfg *config.Config) { cfg.Guardrail.Mode = "observe" }},
		{"Claude Code observe mode", "claudecode", func(cfg *config.Config) { cfg.Guardrail.Mode = "observe" }},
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
			if note := modelContextOf(steeringSessionHook(t, api, ctx, tc.connector, "SessionStart", "s1")); note != whole {
				t.Errorf("note:\n%s\nwant the whole note:\n%s", note, whole)
			}
		})
	}
}

// The OpenClaw plugin asks for each session's note on a route its own
// credential reaches. Steering is not on for openclaw yet, so the answer is
// empty; once it is added, each session gets the note once, and none with
// steering off, or off for openclaw alone.
func TestOpenClawSessionNoteRoute(t *testing.T) {
	steeringTestHome(t)
	on, off := true, false
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	whole := pack.SteeringIndex().SessionNote()
	ask := func(api *APIServer, ctx context.Context, method, body string) (int, map[string]string) {
		t.Helper()
		request := httptest.NewRequest(method, openClawSessionNotePath, strings.NewReader(body)).WithContext(ctx)
		reply := httptest.NewRecorder()
		api.handleOpenClawSessionNote(reply, request)
		var answer map[string]string
		_ = json.Unmarshal(reply.Body.Bytes(), &answer)
		return reply.Code, answer
	}
	openclaw := func(enabled, connectorEnabled *bool) (*APIServer, context.Context) {
		cfg := steeringTestConfig(enabled)
		cfg.Guardrail.Connector = "openclaw"
		cfg.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{
			"openclaw": {Rules: &config.GuardrailRulesConfig{SteeringEnabled: connectorEnabled}},
		}
		return steeringAPI(t, cfg, "openclaw")
	}
	api, ctx := openclaw(&on, nil)
	if code, answer := ask(api, ctx, http.MethodPost, `{"session_id":"s1"}`); code != http.StatusOK || answer["note"] != "" {
		t.Fatalf("openclaw is not steered yet: %d %v, want no note", code, answer)
	}
	steerConnector(t, "openclaw")
	for _, step := range []struct{ name, session, want string }{
		{"first ask", "s1", whole},
		{"same session again", "s1", ""},
		{"another session", "s2", whole},
	} {
		code, answer := ask(api, ctx, http.MethodPost, `{"session_id":"`+step.session+`"}`)
		if note, ok := answer["note"]; code != http.StatusOK || !ok || note != step.want {
			t.Fatalf("%s: %d %v, want the note %q", step.name, code, answer, step.want)
		}
	}
	for name, enabled := range map[string][2]*bool{"steering off": {&off, nil}, "off for openclaw": {&on, &off}} {
		offAPI, offCtx := openclaw(enabled[0], enabled[1])
		if code, answer := ask(offAPI, offCtx, http.MethodPost, `{"session_id":"s1"}`); code != http.StatusOK || answer["note"] != "" {
			t.Fatalf("%s: %d %v", name, code, answer)
		}
	}
	if code, _ := ask(api, ctx, http.MethodGet, ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET answered %d", code)
	}
	if code, _ := ask(api, ctx, http.MethodPost, `{"session_id":`); code != http.StatusBadRequest {
		t.Fatalf("a malformed body answered %d", code)
	}
	if !openClawPluginRoute(http.MethodPost, openClawSessionNotePath) {
		t.Fatal("the plugin credential cannot reach the session note")
	}
}

// A Codex SessionStart the gateway blocks gets no note and does not count as
// told, so the session's next start that goes ahead gets it. Claude Code
// cannot block a SessionStart, so a policy block there still lets the
// session, and its note, go on.
func TestSessionNoteSkipsABlockedSessionStart(t *testing.T) {
	steeringTestHome(t)
	on := true
	const pause = `package defenseclaw.cascade
import rego.v1

decisions contains {"action": "block", "id": "sessions-paused", "reason": "New sessions are paused."} if {
	input.event == "SessionStart"
}
`
	cascade := cascadeModuleConfig(t, "default", pause, "").scannerCfg.Guardrail.Cascade
	paused, err := policy.PrepareCascade(t.Context(), []byte(pause))
	if err != nil {
		t.Fatal(err)
	}
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			cfg := steeringTestConfig(&on)
			if connector == "claudecode" {
				cfg = steeringClaudeCodeConfig(&on)
			}
			cfg.Guardrail.Cascade = cascade
			generation := steeringGeneration(t, cfg, connector)
			generation.CascadePolicy = paused
			api, ctx := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}, withPinnedGeneration(t.Context(), generation)
			first := steeringSessionHook(t, api, ctx, connector, "SessionStart", "s1")
			if connector == "claudecode" {
				if note := modelContextOf(first); !strings.Contains(note, guardrail.SessionNoteHeader) {
					t.Fatalf("the session went on without its note: %v", first)
				}
				return
			}
			if first["continue"] != false {
				t.Fatalf("control: the policy did not block the SessionStart: %v", first)
			}
			if strings.Contains(fmt.Sprint(first), guardrail.SessionNoteHeader) {
				t.Fatalf("the blocked SessionStart carried the note: %v", first)
			}
			generation.CascadePolicy = nil
			if note := modelContextOf(steeringSessionHook(t, api, ctx, connector, "SessionStart", "s1")); !strings.HasPrefix(note, guardrail.SessionNoteHeader) {
				t.Fatalf("the start after a blocked one got no note: %q", note)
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
