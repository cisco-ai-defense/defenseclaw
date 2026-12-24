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
	"errors"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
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
