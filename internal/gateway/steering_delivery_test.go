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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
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
