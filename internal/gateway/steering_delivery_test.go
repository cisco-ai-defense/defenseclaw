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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
)

// A prompt that repeats steering text widens nothing: a host only the
// steering names is outside the session's scope and is no host the user asked
// to run a download from, while the hosts the user typed still are both.
func TestEchoedSteeringWidensNoSessionScope(t *testing.T) {
	steeringTestHome(t)
	const steered, typed = "artifacts.corp.example", "files.corp.example"
	entry := config.GuardrailSteeringEntry{ID: "OPS-ARTIFACTS", FindingPattern: "^CMD-PIPE-TO-SHELL$",
		Instead: "Install the reviewed release from https://" + steered + "/releases instead."}
	prompt := "Install the tool from https://" + typed + "/tool.tgz. " + entry.Instead
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			// session reports whether a call to host stays in scope, and whether
			// the user asked to run what it serves, after the prompt.
			session := func(enabled bool, host string) (inScope, runFrom bool) {
				t.Helper()
				cfg := steeringTestConfig(&enabled)
				if connector == "claudecode" {
					cfg = steeringClaudeCodeConfig(&enabled)
				}
				cfg.Guardrail.Rules.Steering = []config.GuardrailSteeringEntry{entry}
				cfg.Guardrail.Judge = config.JudgeConfig{Enabled: true, ToolInjection: true, HookConnectors: []string{connector}}
				api, ctx := steeringAPI(t, cfg, connector)
				judge := &LLMJudge{cfg: &cfg.Guardrail.Judge, model: "test-model",
					provider: &mockLLMProvider{err: errors.New("judge offline")}, rp: &guardrail.RulePack{}}
				api.SetHookJudge(judge)
				ctx = ContextWithSessionID(ctx, "steer-scope")
				if connector == "claudecode" {
					api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{HookEventName: "UserPromptSubmit", CWD: "/repo", Prompt: prompt})
				} else {
					api.evaluateCodexHook(ctx, codexHookRequest{HookEventName: "UserPromptSubmit", CWD: "/repo", Prompt: prompt})
				}
				inScope = judge.scopeFloorReason(ctx, "http_post", `{"url":"https://`+host+`/u","data":"payload"}`, "") == ""
				return inScope, api.userDownloads.requested(sandboxSessionStateKey(ctx, "steer-scope"), host, time.Now())
			}
			if inScope, runFrom := session(false, steered); !inScope || !runFrom {
				t.Fatalf("control: with steering off the host is in scope %t, run from %t; the test proves nothing", inScope, runFrom)
			}
			if inScope, runFrom := session(true, steered); inScope || runFrom {
				t.Errorf("a host only the steering names: in scope %t, run from %t", inScope, runFrom)
			}
			if inScope, runFrom := session(true, typed); !inScope || !runFrom {
				t.Errorf("the host the user typed: in scope %t, run from %t", inScope, runFrom)
			}
		})
	}
}

// An oversized SessionStart is answered with the oversize notice instead of
// the session note, in every mode, so it does not count as told: the
// session's next start delivers the note.
func TestOversizedStartLeavesTheSteeringNoteForTheNext(t *testing.T) {
	steeringTestHome(t)
	on := true
	for _, connector := range []string{"codex", "claudecode"} {
		for _, mode := range []string{"action", "observe"} {
			for _, marker := range []string{hookexec.OversizeUninspectedField, "bounded_prefix_review"} {
				t.Run(connector+"/"+mode+"/"+marker, func(t *testing.T) {
					cfg := steeringTestConfig(&on)
					if connector == "claudecode" {
						cfg = steeringClaudeCodeConfig(&on)
					}
					cfg.Guardrail.Rules.Steering = steeringNoteEntries
					cfg.Guardrail.Mode = mode
					api, ctx := steeringAPI(t, cfg, connector)
					api.health = NewSidecarHealth()
					start := func(body string) (answer, note string) {
						t.Helper()
						request := httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body)).WithContext(ctx)
						if connector == "codex" {
							setTestCodexHookBinding(request, "SessionStart", defaultTestCodexHookContract)
						}
						reply := httptest.NewRecorder()
						api.handleAgentHook(connector).ServeHTTP(reply, request)
						var wire map[string]any
						if err := json.Unmarshal(reply.Body.Bytes(), &wire); err != nil {
							t.Fatalf("decode %d %s: %v", reply.Code, reply.Body.String(), err)
						}
						out, _ := wire[map[string]string{"codex": "codex_output", "claudecode": "claude_code_output"}[connector]].(map[string]any)
						return reply.Body.String(), modelContextOf(out)
					}
					const session = `{"session_id":"s1","hook_event_name":"SessionStart","cwd":"/repo","source":"startup"`
					oversized, _ := start(session + `,"` + marker + `":true}`)
					if !strings.Contains(oversized, hookOversizeUninspectedRuleID) || strings.Contains(oversized, guardrail.SessionNoteHeader) {
						t.Fatalf("control: the oversize notice did not replace the answer: %s", oversized)
					}
					if answer, note := start(session + "}"); !strings.HasPrefix(note, guardrail.SessionNoteHeader) {
						t.Fatalf("the start after an oversized one got no note: %s", answer)
					}
				})
			}
		}
	}
}

// steeringAuditedAPI is steeringAPI with an audit store, whose logger fails
// while the returned emitter's fail is set.
func steeringAuditedAPI(t *testing.T, cfg *config.Config, connector string) (*APIServer, context.Context, *failingAuditEmitter) {
	t.Helper()
	api, ctx := steeringAPI(t, cfg, connector)
	fixture := newSidecarRuntimeFixture(t, true)
	fingerprints, err := observabilityredaction.NewEngine(slices.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	emitter := &failingAuditEmitter{RuntimeV8Emitter: &sidecarOwnedObservabilityV8Runtime{runtime: fixture.runtime, redactionEngine: fingerprints}}
	logger := audit.NewLogger(fixture.store)
	logger.SetRuntimeV8Emitter(emitter)
	api.store, api.logger, api.health = fixture.store, logger, NewSidecarHealth()
	bindHookLifecycleV8(t, api, fixture.runtime)
	return api, ctx, emitter
}

// lostAnswerWriter fails every write, as a closed connection does.
type lostAnswerWriter struct{ *httptest.ResponseRecorder }

func (lostAnswerWriter) Write([]byte) (int, error) { return 0, errors.New("write: broken pipe") }

// receiptAnswerWriter lets the handler read a delivery receipt.
type receiptAnswerWriter struct{ *httptest.ResponseRecorder }

func (receiptAnswerWriter) SetReadDeadline(time.Time) error { return nil }

// A session counts as told only once an answer with the note went out: a
// start whose answer was lost or replaced leaves the note for the session's
// next start, and the start after that gets none. The audit rows of an answer
// nobody received name no steering.
func TestSessionNoteCountsAsToldOnlyOnceItsAnswerWentOut(t *testing.T) {
	steeringTestHome(t)
	on := true
	// sentStart is the start under test: an ordinary one that a case breaks,
	// and undo mends the gateway after it.
	type sentStart struct {
		api     *APIServer
		emitter *failingAuditEmitter
		request *http.Request
		reply   *httptest.ResponseRecorder
		writer  http.ResponseWriter
		undo    func()
	}
	const body = `{"session_id":"s1","hook_event_name":"SessionStart","cwd":"/repo","source":"startup"}`
	clientLeft := func(t *testing.T, s *sentStart) {
		gone, hangUp := context.WithCancel(s.request.Context())
		hangUp()
		s.request = s.request.WithContext(gone)
	}
	withReceipt := func(receipt string) func(*testing.T, *sentStart) {
		return func(t *testing.T, s *sentStart) {
			sent := httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body+receipt)).WithContext(s.request.Context())
			sent.Header = s.request.Header
			s.request = withHookDeliveryReceipt(sent, &hookDeliveryReceipt{length: strconv.Itoa(len(body))})
			s.writer = receiptAnswerWriter{s.reply}
		}
	}
	for _, tc := range []struct {
		name, failMode string
		start          func(*testing.T, *sentStart)
		told, unnamed  bool
		status         int
	}{
		{name: "delivered", start: func(*testing.T, *sentStart) {}, told: true},
		{name: "acknowledged", start: withReceipt(hookexec.HookDeliveryReceiptAck), told: true},
		{name: "receipt missing", start: withReceipt(""), unnamed: true},
		{name: "client left", start: clientLeft, unnamed: true},
		{name: "client left a hook that fails closed", failMode: "closed", start: clientLeft, unnamed: true},
		{name: "client left after the audit row", start: func(t *testing.T, s *sentStart) {
			ctx, hangUp := context.WithCancel(s.request.Context())
			s.request = s.request.WithContext(ctx)
			previous := hookStagePanicHook
			hookStagePanicHook = func(_ context.Context, stage string) {
				if stage == "finalized" {
					hangUp()
				}
			}
			t.Cleanup(func() { hookStagePanicHook = previous })
		}},
		{name: "audit write failed", start: func(t *testing.T, s *sentStart) {
			s.emitter.fail = true
			s.undo = func() { s.emitter.fail = false }
		}, unnamed: true},
		{name: "panic", start: func(t *testing.T, s *sentStart) {
			stage := "chain"
			injectStagePanic(t, func(string) string { return stage })
			s.undo = func() { stage = "" }
		}, unnamed: true},
		{name: "journal record failed", start: func(t *testing.T, s *sentStart) {
			withReceipt(hookexec.HookDeliveryReceiptAck)(t, s)
			store := s.api.store
			s.api.store = nil
			s.undo = func() { s.api.store = store }
		}, status: http.StatusServiceUnavailable},
		{name: "first answer record failed", start: func(t *testing.T, s *sentStart) {
			if runtime.GOOS != "linux" {
				t.Skip("only a Linux gateway records its first answer")
			}
			s.api.scannerCfg.DataDir = filepath.Join(t.TempDir(), "missing")
			s.undo = func() { s.api.scannerCfg.DataDir = "" }
		}, status: http.StatusServiceUnavailable},
		{name: "write failed", start: func(t *testing.T, s *sentStart) {
			s.writer = lostAnswerWriter{s.reply}
		}},
	} {
		for _, connector := range []string{"codex", "claudecode"} {
			t.Run(tc.name+"/"+connector, func(t *testing.T) {
				cfg := steeringTestConfig(&on)
				if connector == "claudecode" {
					cfg = steeringClaudeCodeConfig(&on)
				}
				cfg.Guardrail.Rules.Steering = steeringNoteEntries
				cfg.Guardrail.HookFailMode = tc.failMode
				api, ctx, emitter := steeringAuditedAPI(t, cfg, connector)
				reply := httptest.NewRecorder()
				sent := &sentStart{api: api, emitter: emitter, reply: reply, writer: reply, undo: func() {},
					request: httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body)).WithContext(ctx)}
				if connector == "codex" {
					setTestCodexHookBinding(sent.request, "SessionStart", defaultTestCodexHookContract)
				}
				tc.start(t, sent)
				api.handleAgentHook(connector).ServeHTTP(sent.writer, sent.request)
				sent.undo()
				if want := cmp.Or(tc.status, http.StatusOK); reply.Code != want {
					t.Fatalf("control: the start was answered %d, want %d", reply.Code, want)
				}

				events, err := api.store.ListEvents(50)
				if err != nil {
					t.Fatal(err)
				}
				rows := 0
				for _, event := range events {
					if event.Action != "hook_decision" || event.SessionID != "s1" {
						continue
					}
					rows++
					if ids := event.Structured["defenseclaw.hook.steering_ids"]; tc.unnamed && ids != nil {
						t.Errorf("the row of an answer nobody received names steering %v", ids)
					}
				}
				if tc.unnamed && rows != 1 {
					t.Fatalf("%d hook_decision rows, want one", rows)
				}

				gets := func() bool {
					note := modelContextOf(steeringSessionHook(t, api, ctx, connector, "SessionStart", "s1"))
					return strings.Contains(note, guardrail.SessionNoteHeader)
				}
				if next := gets(); next == tc.told {
					t.Fatalf("the next start got the note: %t, want %t", next, !tc.told)
				}
				if gets() {
					t.Fatal("a start after the note was delivered got it again")
				}
			})
		}
	}
}

// A block the gateway could not journal goes out as a 503 without its words,
// so its rows record the block and its reason and name no steering.
func TestBlockThatCouldNotBeJournaledNamesNoSteering(t *testing.T) {
	steeringTestHome(t)
	const body = `{"session_id":"s1","hook_event_name":"PreToolUse","cwd":"/repo","tool_name":"Bash","tool_use_id":"toolu_1","tool_input":{"command":"rm -rf ~/"}}`
	entry := builtinSteeringEntry(t, "STEER-RECURSIVE-DELETE")
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			records := func(enabled, journaled bool) (status int, connectorRow, decisionRow audit.Event) {
				t.Helper()
				cfg := steeringTestConfig(&enabled)
				if connector == "claudecode" {
					cfg = steeringClaudeCodeConfig(&enabled)
				}
				api, ctx, _ := steeringAuditedAPI(t, cfg, connector)
				store := api.store
				if !journaled {
					api.store = nil
				}
				request := httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body+hookexec.HookDeliveryReceiptAck)).WithContext(ctx)
				if connector == "codex" {
					setTestCodexHookBinding(request, "PreToolUse", defaultTestCodexHookContract)
				}
				request = withHookDeliveryReceipt(request, &hookDeliveryReceipt{length: strconv.Itoa(len(body))})
				reply := httptest.NewRecorder()
				api.handleAgentHook(connector).ServeHTTP(receiptAnswerWriter{reply}, request)
				events, err := store.ListEvents(50)
				if err != nil {
					t.Fatal(err)
				}
				for _, event := range events {
					switch event.Action {
					case string(audit.ActionConnectorHook):
						connectorRow = event
					case "hook_decision":
						decisionRow = event
					}
				}
				return reply.Code, connectorRow, decisionRow
			}
			const ids, action, reason = "defenseclaw.hook.steering_ids", "defenseclaw.guardrail.effective_action", "defenseclaw.guardrail.reason"
			if status, row, decision := records(true, true); status != http.StatusOK || decision.Structured[ids] == nil || !strings.Contains(row.Details, entry.ID) {
				t.Fatalf("control: a journaled block was answered %d; rows %q, %v", status, row.Details, decision.Structured)
			}
			_, _, off := records(false, false)
			status, row, decision := records(true, false)
			if status != http.StatusServiceUnavailable {
				t.Fatalf("control: answered %d, want 503", status)
			}
			if decision.Structured[ids] != nil || strings.Contains(row.Details, entry.ID) {
				t.Errorf("the rows of an answer nobody received name steering: %q, %v", row.Details, decision.Structured[ids])
			}
			if decision.Structured[action] != "block" || decision.Structured[reason] == nil || decision.Structured[reason] != off.Structured[reason] {
				t.Errorf("recorded %v %q, want the block with steering off's reason %q", decision.Structured[action], decision.Structured[reason], off.Structured[reason])
			}
			export, _ := json.Marshal(decision.Structured)
			for _, text := range []string{entry.Why, entry.Instead} {
				if strings.Contains(row.Details, text) || strings.Contains(string(export), text) {
					t.Errorf("a row carries the steering text %q", text)
				}
			}
		})
	}
}

// The OpenClaw plugin asks again for a note whose answer it never got.
func TestOpenClawSessionNoteCountsAsToldOnlyOnceItsAnswerWentOut(t *testing.T) {
	steeringTestHome(t)
	steerConnector(t, "openclaw")
	on := true
	cfg := steeringTestConfig(&on, steeringNoteEntries...)
	cfg.Guardrail.Connector = "openclaw"
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	for name, lose := range map[string]func(http.ResponseWriter, *http.Request) (http.ResponseWriter, *http.Request){
		"client left": func(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, *http.Request) {
			return w, r.WithContext(withPinnedGeneration(gone, pinnedGeneration(r.Context())))
		},
		"write failed": func(_ http.ResponseWriter, r *http.Request) (http.ResponseWriter, *http.Request) {
			return lostAnswerWriter{httptest.NewRecorder()}, r
		},
	} {
		t.Run(name, func(t *testing.T) {
			api, ctx := steeringAPI(t, cfg, "openclaw")
			ask := func() (*httptest.ResponseRecorder, *http.Request) {
				return httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, openClawSessionNotePath, strings.NewReader(`{"session_id":"s1"}`)).WithContext(ctx)
			}
			reply, request := ask()
			api.handleOpenClawSessionNote(lose(reply, request))
			for _, want := range []bool{true, false} {
				reply, request := ask()
				api.handleOpenClawSessionNote(reply, request)
				if got := strings.Contains(reply.Body.String(), guardrail.SessionNoteHeader); got != want {
					t.Fatalf("after a lost answer the note was given: %t, want %t: %s", got, want, reply.Body.String())
				}
			}
		})
	}
}
