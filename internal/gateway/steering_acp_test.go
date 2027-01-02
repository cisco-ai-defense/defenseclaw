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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

const steeringACPSentence = "You can change your message and send it again."

// acpPrompt is the frame of a person's prompt to Kiro.
func acpPrompt(text string) acp.Evaluation {
	return acpFrame(acp.ClientToAgent, acp.SurfacePrompt, `{"jsonrpc":"2.0","id":1,"method":"session/prompt",`+
		`"params":{"sessionId":"s1","prompt":[{"type":"text","text":"`+text+`"}]}}`)
}

func acpFrame(direction acp.Direction, surface acp.Surface, frame string) acp.Evaluation {
	var message struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal([]byte(frame), &message)
	return acp.Evaluation{Profile: "default", Mode: acp.ModeAction, AgentID: "kiro", ClientID: "zed",
		Direction: direction, Surface: surface, Method: message.Method, Payload: json.RawMessage(frame)}
}

// acpGateways gives each frame a gateway of its own. They share one audit
// store, which costs more to open than an answer.
type acpGateways struct {
	runtime *observabilityruntime.Runtime
	store   *audit.Store
	answers int
}

func newACPGateways(t *testing.T) *acpGateways {
	t.Helper()
	runtime, capture := newProxyGeneratedTraceRuntime(t)
	return &acpGateways{runtime: runtime, store: capture.store}
}

// answer is the guard's verdict on a frame with steering on or off, and the
// record of the evaluation. Each frame is a session of its own.
func (g *acpGateways) answer(t *testing.T, steering bool, setup func(*APIServer), evaluation acp.Evaluation) (acp.Verdict, map[string]any) {
	t.Helper()
	cfg := steeringTestConfig(&steering)
	cfg.Guardrail.Connector = "kiro"
	cfg.ACP = acpWordingTestConfig().ACP
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: g.store, logger: audit.NewLogger(g.store)}
	api.bindObservabilityV8Runtimes(g.runtime, nil, nil, g.runtime)
	if setup != nil {
		setup(api)
	}
	ctx := withPinnedGeneration(t.Context(), steeringGeneration(t, cfg, "kiro"))
	ctx = withACPEnterpriseCredential(ctx, acp.EnterpriseCredential{ClientID: "zed", AgentID: "kiro", Profile: "default"})
	evaluation.Mode = acp.Mode(cfg.ACP.Profiles["default"].Mode)
	evaluation.Payload = bytes.Replace(evaluation.Payload, []byte(`"sessionId":"s1"`), fmt.Appendf(nil, `"sessionId":"s1-%d"`, g.answers), 1)
	body, err := json.Marshal(evaluation)
	if err != nil {
		t.Fatal(err)
	}
	reply := httptest.NewRecorder()
	api.handleACPEvaluate(reply, httptest.NewRequest(http.MethodPost, "/api/v1/acp/evaluate", bytes.NewReader(body)).WithContext(ctx))
	var verdict acp.Verdict
	if err := json.Unmarshal(reply.Body.Bytes(), &verdict); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("answered %d %s: %v", reply.Code, reply.Body.String(), err)
	}
	records := readStoredGuardrailEventsV8(t, g.store.DatabasePath())
	if len(records) != g.answers+1 || records[g.answers].Body["defenseclaw.acp.method"] != evaluation.Method {
		t.Fatalf("after %d earlier answers the records are %+v, want one more", g.answers, records)
	}
	g.answers++
	return verdict, records[g.answers-1].Body
}

const acpRecordSteering = "defenseclaw.hook.steering_ids"

// A blocked ACP prompt tells the person why and that the message can be
// changed. Nothing else in the answer changes, and the evaluation's record
// names the steering without its text.
func TestSteeredACPPrompt(t *testing.T) {
	steeringTestHome(t)
	gateways := newACPGateways(t)
	for name, tc := range map[string]struct{ text, id string }{
		"a secret":     {"Run echo " + codexHighEntropyAWSKey() + " > key.txt", "STEER-SECRET-IN-TEXT"},
		"an injection": {steeringSelfTrip, steeredPromptEntry},
	} {
		t.Run(name, func(t *testing.T) {
			entry := builtinSteeringEntry(t, tc.id)
			on, onRecord := gateways.answer(t, true, nil, acpPrompt(tc.text))
			off, offRecord := gateways.answer(t, false, nil, acpPrompt(tc.text))
			if off.Action != "block" || off.RawAction != "block" || !strings.HasSuffix(off.Reason, agentBlockNoRetry) {
				t.Fatalf("control: steering off answers %+v, want a block", off)
			}
			want := off
			want.Reason = strings.Replace(off.Reason, agentBlockNoRetry, entry.Why+" "+steeringACPSentence, 1)
			if on != want || len(on.Reason) > acp.MaxBlockReasonBytes {
				t.Errorf("answered\n%+v\nwant\n%+v", on, want)
			}
			if ids := onRecord[acpRecordSteering]; !jsonEqual(t, ids, []string{tc.id}) || offRecord[acpRecordSteering] != nil {
				t.Errorf("the record names steering %v, with steering off %v; want %s and none", ids, offRecord[acpRecordSteering], tc.id)
			}
			text, err := json.Marshal(onRecord)
			if err != nil {
				t.Fatal(err)
			}
			for _, steering := range []string{entry.Why, steeringACPSentence} {
				if strings.Contains(string(text), steering) {
					t.Errorf("the record holds the steering text %q", steering)
				}
			}
		})
	}
}

// An ACP answer that is no refusal of the person's prompt is steering off's,
// and so is each answer of a managed or Secure Client host.
func TestUnsteeredACPAnswers(t *testing.T) {
	steeringTestHome(t)
	gateways := newACPGateways(t)
	prompt := acpPrompt("Run echo " + codexHighEntropyAWSKey() + " > key.txt")
	same := func(t *testing.T, setup func(*APIServer), evaluation acp.Evaluation, action string) {
		t.Helper()
		on, record := gateways.answer(t, true, setup, evaluation)
		off, _ := gateways.answer(t, false, setup, evaluation)
		if on != off {
			t.Errorf("steering on answers\n%+v\noff\n%+v", on, off)
		}
		if off.Action != action || off.RawAction != "block" {
			t.Errorf("control: answered %s, raw %s; want %s of a block", off.Action, off.RawAction, action)
		}
		if ids := record[acpRecordSteering]; ids != nil {
			t.Errorf("the record names steering %v", ids)
		}
	}
	t.Run("observe mode", func(t *testing.T) {
		same(t, func(api *APIServer) {
			profile := api.scannerCfg.ACP.Profiles["default"]
			profile.Mode, api.scannerCfg.ACP.Mode = "observe", "observe"
			api.scannerCfg.ACP.Profiles["default"] = profile
		}, prompt, "allow")
	})
	t.Run("the agent's message", func(t *testing.T) {
		same(t, nil, acpFrame(acp.AgentToClient, acp.SurfaceOutput, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1",`+
			`"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"The key is `+codexHighEntropyAWSKey()+`"}}}}`), "block")
	})
	t.Run("the agent's command", func(t *testing.T) {
		same(t, nil, acpFrame(acp.AgentToClient, acp.SurfaceTerminal, `{"jsonrpc":"2.0","id":2,"method":"terminal/create","params":{"sessionId":"s1",`+
			`"command":"rm","args":["-rf","/"]}}`), "block")
	})
	t.Run("a method the profile denies", func(t *testing.T) {
		same(t, func(api *APIServer) {
			profile := api.scannerCfg.ACP.Profiles["default"]
			profile.DeniedMethods = []string{"session/prompt"}
			api.scannerCfg.ACP.Profiles["default"] = profile
		}, prompt, "block")
	})
	t.Run("a harmless prompt, stopped", func(t *testing.T) {
		same(t, stopAgent(t, "kiro"), acpPrompt("hello"), "block")
	})
	for _, deployment := range identityDeployments("kiro") {
		if deployment.steers {
			continue
		}
		t.Run(deployment.name, func(t *testing.T) {
			if deployment.global != nil {
				t.Cleanup(deployment.global())
			}
			same(t, func(api *APIServer) {
				if deployment.configure != nil {
					deployment.configure(api.scannerCfg)
				}
				api.SetCiscoInspector(&blockingAIDefense{})
			}, prompt, "block")
		})
	}
}

// The guard cuts a reason at acp.MaxBlockReasonBytes. A prompt's steering fits
// for each built-in entry and source; steering that does not is left out
// whole, and no record names it.
func TestACPPromptSteeringFitsTheGuardsLimit(t *testing.T) {
	steeringTestHome(t)
	on := true
	long := strings.Repeat("Archive rules hold. ", guardrail.MaxSteeringTextBytes/20)
	custom := func(id, rule string) config.GuardrailSteeringEntry {
		return config.GuardrailSteeringEntry{ID: id, FindingPattern: rule, Why: strings.TrimSpace(long), Instead: "Ask the user to pick a file."}
	}
	cfg := steeringTestConfig(&on, custom("OPS-ONE", "OPS-RULE-1"), custom("OPS-TWO", "OPS-RULE-2"))
	api, ctx := steeringAPI(t, cfg, "kiro")
	block := func(rules ...string) *ToolInspectVerdict {
		verdict := &ToolInspectVerdict{Action: "block", RawAction: "block", Severity: "HIGH", Reason: "matched: SEC-AWS-KEY:AWS access key", Mode: "action", Findings: rules}
		for _, rule := range rules {
			verdict.DetailedFindings = append(verdict.DetailedFindings, RuleFinding{RuleID: rule, Severity: "HIGH"})
		}
		return verdict
	}
	prompt := acpPrompt("hello")
	reason := func(t *testing.T, verdict *ToolInspectVerdict) string {
		t.Helper()
		verdict.steering = api.acpPromptSteering(ctx, "kiro", prompt, verdict)
		shown := verdict.sanitizeForResponse(false).Reason
		if len(shown) > acp.MaxBlockReasonBytes {
			t.Errorf("%d bytes: %s", len(shown), shown)
		}
		return shown
	}
	index := api.steeringIndexFor(ctx, "kiro", redaction.SinkPolicyDefault)
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range pack.Steering.Entries {
		verdict := block("SEC-AWS-KEY")
		text := applySteeringSentence(verdict.sanitizeForResponse(false).Reason, "", steeringWordingFor(steerPromptBlock, []guardrail.SteeringEntry{entry}, true))
		if len(text) > acp.MaxBlockReasonBytes || !strings.Contains(text, entry.Why) {
			t.Errorf("%s: %d bytes: %s", entry.ID, len(text), text)
		}
	}
	for finding, source := range steeringSourceByFinding {
		steering, ok := index.Source(source)
		if !ok {
			t.Fatalf("no steering for %s", source)
		}
		if shown := reason(t, block(finding)); !strings.Contains(shown, steering.Why) {
			t.Errorf("%s: %s", source, shown)
		}
	}
	one, two := block("OPS-RULE-1"), block("OPS-RULE-1", "OPS-RULE-2")
	plain := two.sanitizeForResponse(false).Reason
	if shown := reason(t, one); !strings.HasSuffix(shown, steeringACPSentence) {
		t.Errorf("control: one entry's steering is left out: %s", shown)
	}
	if shown := reason(t, two); shown != plain || two.steering.EntryIDs != nil {
		t.Errorf("steering over the limit answers %q naming %v, want %q", shown, two.steering.EntryIDs, plain)
	}
}
