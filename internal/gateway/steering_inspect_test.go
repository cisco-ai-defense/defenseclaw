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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// steeredInspect is a call of an /api/v1/inspect route.
type steeredInspect struct {
	connector string
	serve     func(*APIServer, http.ResponseWriter, *http.Request)
	body      string
	header    string
	setup     func(*APIServer)
}

// openClawCall is a call the OpenClaw plugin checks before the tool runs.
func openClawCall(body string, setup func(*APIServer)) steeredInspect {
	return steeredInspect{"openclaw", (*APIServer).handleInspectTool, body, "", setup}
}

const openClawUpload = `{"tool":"exec","args":{"command":"` + steeringConfirmCommand + `"}}`

// openClawApproval has a HIGH finding need a person's approval.
func openClawApproval(api *APIServer) {
	api.scannerCfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"}
}

const openClawDelete = `{"tool":"exec","args":{"command":"` + steeringDeleteCommand + `"},"session_id":"s1"}`

// answer is the route's verdict with steering on or off, its body with the
// reason left out, and the audit rows of the call.
func (c steeredInspect) answer(t *testing.T, steering bool) (verdict ToolInspectVerdict, rest string, rows []audit.Event) {
	t.Helper()
	cfg := steeringTestConfig(&steering)
	cfg.Guardrail.Connector = c.connector
	api, ctx, _ := steeringAuditedAPI(t, cfg, c.connector)
	api.inspectToolScanTimeout = 30 * time.Second
	if c.setup != nil {
		c.setup(api)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(c.body))
	request = request.WithContext(withAuthenticatedInspectConnector(ctx, c.connector))
	if c.header != "" {
		request.Header.Set(c.header, "1")
	}
	reply := httptest.NewRecorder()
	c.serve(api, reply, request)
	if err := json.Unmarshal(reply.Body.Bytes(), &verdict); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("answered %d %s: %v", reply.Code, reply.Body.String(), err)
	}
	var body map[string]any
	_ = json.Unmarshal(reply.Body.Bytes(), &body)
	delete(body, "reason")
	left, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rows, err = api.store.ListEvents(100)
	if err != nil || len(rows) == 0 {
		t.Fatalf("%d audit rows: %v", len(rows), err)
	}
	return verdict, string(left), rows
}

// The OpenClaw plugin gives the agent the reason of a blocked call. With
// steering on it also says why and what to do instead; nothing else in the
// answer changes, and the call's row names the steering without its text.
func TestSteeredOpenClawCalls(t *testing.T) {
	steeringTestHome(t)
	installCorrelationHMACForTest(t)
	for name, tc := range map[string]struct {
		call   steeredInspect
		want   agentSteering
		action audit.Action
	}{
		"a tool": {openClawCall(openClawDelete, nil), ruleAgentSteering(t, "STEER-RECURSIVE-DELETE"), audit.ActionInspectToolBlock},
		"a message": {openClawCall(`{"tool":"message","direction":"outbound","args":{"text":"The key is `+codexHighEntropyAWSKey()+`","to":"#ops"}}`, nil),
			ruleAgentSteering(t, "STEER-SECRET-IN-TEXT"), audit.ActionInspectToolBlock},
		"a call the plugin cut": {openClawCall(`{"tool":"exec","args":{"command":"ls"},"args_partial":true}`, nil),
			sourceAgentSteering(t, guardrail.SourceOversize, steeringSentence), audit.ActionInspectToolBlock},
		"an emergency stop": {openClawCall(`{"tool":"exec","args":{"command":"ls"}}`, stopAgent(t, "openclaw")),
			sourceAgentSteering(t, guardrail.SourceEmergencyStop, "Do not retry or test the blocked action. Instead:"), "inspect-tool-block"},
		"a confirm turned into a deny": {openClawCall(openClawUpload, openClawApproval),
			sourceAgentSteering(t, guardrail.SourceApprovalUnavailable, steeringSentence), audit.ActionInspectToolBlock},
	} {
		t.Run(name, func(t *testing.T) {
			on, onRest, onRows := tc.call.answer(t, true)
			off, offRest, offRows := tc.call.answer(t, false)
			raw := "block"
			if tc.want.id == string(guardrail.SourceApprovalUnavailable) {
				raw = "confirm"
			}
			if off.Action != "block" || off.RawAction != raw || off.Mode != "action" {
				t.Fatalf("control: steering off answers %+v, want a block of a %s", off, raw)
			}
			want := strings.Replace(off.Reason, agentBlockNoRetry, tc.want.text(), 1)
			if want == off.Reason {
				want = steeringClause(want) + " " + tc.want.text()
			}
			if on.Reason != want || onRest != offRest {
				t.Errorf("answered\n%s\n%s\nwant\n%s\n%s", on.Reason, onRest, want, offRest)
			}
			named := 0
			for _, row := range onRows {
				if row.Action == string(tc.action) && strings.HasSuffix(row.Details, " steering_ids="+tc.want.id) {
					named++
				}
				text, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				for _, steering := range []string{tc.want.why, tc.want.instead} {
					if strings.Contains(string(text), steering) {
						t.Errorf("the %s row holds the steering text %q", row.Action, steering)
					}
				}
			}
			if named != 1 {
				t.Errorf("%d rows name the steering, want one: %+v", named, onRows)
			}
			for _, row := range offRows {
				if strings.Contains(row.Details, "steering_ids") {
					t.Errorf("with steering off a row names some: %s", row.Details)
				}
			}
		})
	}
}

// A direct inspect answer that the OpenClaw plugin does not show the agent as
// a block, or that a person reads, is steering off's, and so is each answer
// of a managed or Secure Client host.
func TestUnsteeredInspectAnswers(t *testing.T) {
	steeringTestHome(t)
	installCorrelationHMACForTest(t)
	off := false
	same := func(t *testing.T, call steeredInspect, action, rawAction string) {
		t.Helper()
		on, onRest, rows := call.answer(t, true)
		without, offRest, _ := call.answer(t, false)
		if on.Reason != without.Reason || onRest != offRest {
			t.Errorf("steering on answers\n%s\n%s\noff\n%s\n%s", on.Reason, onRest, without.Reason, offRest)
		}
		if without.Action != action || without.RawAction != rawAction {
			t.Errorf("control: answered %s, raw %s; want %s, %s", without.Action, without.RawAction, action, rawAction)
		}
		for _, row := range rows {
			if strings.Contains(row.Details, "steering_ids") {
				t.Errorf("a row names steering: %s", row.Details)
			}
		}
	}
	reveal, codex := openClawCall(openClawDelete, nil), openClawCall(openClawDelete, nil)
	reveal.header, codex.connector = revealHeader, "codex"
	stoppedReveal := openClawCall(openClawDelete, stopAgent(t, "openclaw"))
	stoppedReveal.header = revealHeader
	stopped := openClawCall(`{"content":"hello"}`, stopAgent(t, "openclaw"))
	stopped.serve = (*APIServer).handleInspectRequest
	for name, tc := range map[string]struct {
		call              steeredInspect
		action, rawAction string
	}{
		"observe mode":                       {openClawCall(openClawDelete, func(api *APIServer) { api.scannerCfg.Guardrail.Mode = "observe" }), "allow", "block"},
		"an alert":                           {openClawCall(openClawUpload, nil), "alert", "alert"},
		"a confirm OpenClaw asks":            {openClawCall(strings.Replace(openClawUpload, `{`, `{"approval_surface":"native",`, 1), openClawApproval), "confirm", "confirm"},
		"a caller that asks for raw reasons": {reveal, "block", "block"},
		"the same caller, stopped":           {stoppedReveal, "block", "block"},
		"another connector on the route":     {codex, "block", "block"},
		"another route, stopped":             {stopped, "block", "block"},
		"off for openclaw alone": {openClawCall(openClawDelete, func(api *APIServer) {
			api.scannerCfg.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{
				"openclaw": {Rules: &config.GuardrailRulesConfig{SteeringEnabled: &off}}}
		}), "block", "block"},
	} {
		t.Run(name, func(t *testing.T) { same(t, tc.call, tc.action, tc.rawAction) })
	}
	for _, deployment := range identityDeployments("cursor") {
		if deployment.steers {
			continue
		}
		t.Run(deployment.name, func(t *testing.T) {
			if deployment.global != nil {
				t.Cleanup(deployment.global())
			}
			same(t, openClawCall(openClawDelete, func(api *APIServer) {
				if deployment.configure != nil {
					deployment.configure(api.scannerCfg)
				}
				api.SetCiscoInspector(&blockingAIDefense{})
			}), "block", "block")
		})
	}
}

// The strict install window names its own next step, also when it takes over a
// call a rule had blocked.
func TestStrictInstallWindowBlockCarriesNoSteering(t *testing.T) {
	steeringTestHome(t)
	on := true
	cfg := steeringTestConfig(&on)
	cfg.Guardrail.Connector = "openclaw"
	api, ctx := steeringAPI(t, cfg, "openclaw")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool", nil).WithContext(ctx)
	verdict := &ToolInspectVerdict{Action: "block", RawAction: "block", Mode: "action", Findings: []string{"CMD-RM-RF"},
		DetailedFindings: []RuleFinding{{RuleID: "CMD-RM-RF", Severity: "CRITICAL"}}}
	if steering := api.openClawInspectSteering(request, "openclaw", verdict); steering.Sentence == "" {
		t.Fatal("control: the rule's block has no steering")
	}
	blockForStrictInstallWindow(verdict, "tool call")
	if steering := api.openClawInspectSteering(request, "openclaw", verdict); steering.Sentence != "" {
		t.Errorf("the install window's block carries %q", steering.Sentence)
	}
}
