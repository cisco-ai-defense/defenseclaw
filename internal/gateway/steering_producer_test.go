// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
)

// steeringHookAnswer is the wire answer to body, a PreToolUse call of
// connector sent to its hook endpoint.
func steeringHookAnswer(t *testing.T, api *APIServer, ctx context.Context, connector, body string) map[string]any {
	t.Helper()
	if api.health == nil {
		api.health = NewSidecarHealth()
	}
	path := map[string]string{"codex": "/api/v1/codex/hook", "claudecode": "/api/v1/claude-code/hook"}[connector]
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	if connector == "codex" {
		request.Header.Set(hookpaths.Header, hookpaths.Resolve([]byte(body)))
		setTestCodexHookBinding(request, "PreToolUse", defaultTestCodexHookContract)
	}
	reply := httptest.NewRecorder()
	api.handleAgentHook(connector).ServeHTTP(reply, request)
	var answer map[string]any
	if err := json.Unmarshal(reply.Body.Bytes(), &answer); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("status=%d err=%v body=%.400s", reply.Code, err, reply.Body.String())
	}
	delete(answer, "evaluation_id")
	return answer
}

// nativeDecision is the PreToolUse decision in a wire answer's native output,
// the answer in the agent's own format; nil without one.
func nativeDecision(answer map[string]any) map[string]any {
	for _, key := range []string{"codex_output", "claude_code_output", "hook_output"} {
		output, _ := answer[key].(map[string]any)
		specific, _ := output["hookSpecificOutput"].(map[string]any)
		if _, ok := specific["permissionDecisionReason"].(string); ok {
			return specific
		}
	}
	return nil
}

// nativeDecisionReason is the reason the agent reads in a wire answer's
// native PreToolUse output.
func nativeDecisionReason(answer map[string]any) string {
	reason, _ := nativeDecision(answer)["permissionDecisionReason"].(string)
	return reason
}

// sameButWhatTheAgentReads fails unless with and without differ only in the
// text of the reason, its native rendering and the context rendered from it,
// and with's reason reads want in both places. The native decision itself
// (permissionDecision) must be the same.
func sameButWhatTheAgentReads(t *testing.T, name string, with, without map[string]any, want string) {
	t.Helper()
	if with["reason"] != want || nativeDecisionReason(with) != want {
		t.Fatalf("%s: steered answer = %q / %q, want %q", name, with["reason"], nativeDecisionReason(with), want)
	}
	for _, answer := range []map[string]any{with, without} {
		answer["reason"] = ""
		if decision := nativeDecision(answer); decision != nil {
			decision["permissionDecisionReason"] = ""
		}
		if _, ok := answer["additional_context"]; ok {
			answer["additional_context"] = ""
		}
	}
	if !jsonEqual(t, with, without) {
		t.Fatalf("%s: steering changed more than what the agent reads:\n%v\n%v", name, with, without)
	}
}

// An emergency stop in deny mode tells a steered agent to stop and tell the
// user; with steering off the answer is the parent build's.
func TestEmergencyStopBlockCarriesItsSteering(t *testing.T) {
	steeringTestHome(t)
	source := builtinSourceSteering(t, guardrail.SourceEmergencyStop)
	answer := func(connector string, enabled *bool) map[string]any {
		cfg := steeringTestConfig(enabled)
		cfg.Guardrail.Connector = connector
		cfg.DataDir = t.TempDir()
		health := NewSidecarHealth()
		store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(cfg.DataDir)})
		stop := NewEmergencyStopRuntime(store, nil, health, func() *config.Config { return cfg }, nil)
		t.Cleanup(stop.Stop)
		engageTestStop(t, stop, &emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-steer", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny,
			Scope: emergencystop.Scope{Connectors: []string{connector}}, Reason: "pause the agent",
		})
		api, ctx := steeringAPI(t, cfg, connector)
		api.health = health
		api.SetEmergencyStop(stop)
		return steeringHookAnswer(t, api, ctx, connector,
			`{"hook_event_name":"PreToolUse","session_id":"es","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"echo hello"}}`)
	}
	on, off := true, false
	for _, connector := range []string{"codex", "claudecode"} {
		const stopReason = "EMERGENCY_STOP (deny): pause the agent [es-steer]"
		without := answer(connector, &off)
		if without["action"] != "block" || without["reason"] != stopReason || nativeDecisionReason(without) != stopReason {
			t.Fatalf("%s: emergency stop without steering = %v", connector, without)
		}
		want := stopReason + ". " + source.Why + " Do not retry or test the blocked action. Instead: " + source.Instead
		sameButWhatTheAgentReads(t, connector, answer(connector, &on), without, want)
	}
}

// A call too large for the hook to send whole is blocked as uninspected in
// action mode; a steered agent is told to split it.
func TestOversizeUninspectedBlockCarriesItsSteering(t *testing.T) {
	steeringTestHome(t)
	source := builtinSourceSteering(t, guardrail.SourceOversize)
	full := `{"hook_event_name":"PreToolUse","session_id":"s","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"echo hello","description":"` +
		strings.Repeat("d", 2<<20) + `"}}`
	review := string(hookexec.OversizedReviewPayload([]byte(full[:hookexec.DefaultMaxBody]), "PreToolUse"))
	if !strings.Contains(review, `"`+hookexec.OversizeUninspectedField+`":true`) {
		t.Fatalf("the review is not marked uninspected: %.300s", review)
	}
	on, off := true, false
	for _, connector := range []string{"codex", "claudecode"} {
		answer := func(enabled *bool) map[string]any {
			cfg := steeringTestConfig(enabled)
			cfg.Guardrail.Connector = connector
			api, ctx := steeringAPI(t, cfg, connector)
			return steeringHookAnswer(t, api, ctx, connector, review)
		}
		without := answer(&off)
		if without["action"] != "block" || without["reason"] != oversizeUninspectedReason ||
			!strings.Contains(fmt.Sprint(without["rule_ids"]), hookOversizeUninspectedRuleID) {
			t.Fatalf("%s: oversize review without steering = %v", connector, without)
		}
		want := oversizeUninspectedReason + " " + source.Why + " " + steeringSentence + " " + source.Instead
		sameButWhatTheAgentReads(t, connector, answer(&on), without, want)
	}
}

// A cascade floor marks the block it kept (CASCADE-CRITICAL-FLOOR,
// CASCADE-PROVEN-BLOCK-FLOOR) beside the rule findings that proved it. The
// marker names no source, so the block carries those rules' steering.
func TestCascadeFloorsKeepTheirRuleSteering(t *testing.T) {
	steeringTestHome(t)
	on := true
	cfg := steeringTestConfig(&on)
	cfg.Guardrail.Cascade.Admin.CriticalFloor = guardrailActionBlock
	api, ctx := steeringCodexAPI(t, cfg)
	proven := func(action string) *ToolInspectVerdict {
		return &ToolInspectVerdict{Action: action, Severity: "CRITICAL", Findings: []string{"CMD-RM-RF"},
			DetailedFindings: []RuleFinding{{RuleID: "CMD-RM-RF", Severity: "CRITICAL", Confidence: 0.95}}}
	}
	critical := api.applyCascadeFinal(ctx, "codex", "tool_call", "PreToolUse", "Bash", proven(guardrailActionConfirm))
	provenBlock := proven(guardrailActionAlert)
	provenBlock.applyCascadeOutcome(cascadeFinalAction(guardrailActionAlert, true, false, true, true, nil, nil,
		guardrailActionAlert, cfg.ResolveCascade("codex")), nil)
	for marker, verdict := range map[string]*ToolInspectVerdict{cascadeCriticalFloorID: critical, cascadeProvenBlockID: provenBlock} {
		if verdict.Action != guardrailActionBlock || !slices.Contains(verdict.Findings, marker) {
			t.Fatalf("%s: verdict %s %v, want a block the floor marked", marker, verdict.Action, verdict.Findings)
		}
		if got := api.steeringFor(ctx, "codex", steerBlock, verdict, redaction.SinkPolicyDefault); !slices.Equal(got.EntryIDs, []string{"STEER-RECURSIVE-DELETE"}) {
			t.Errorf("%s: the block carries %v (%q), want the steering of CMD-RM-RF's entry", marker, got.EntryIDs, got.Sentence)
		}
	}
}

// A call only the asset policy blocks carries the asset policy's steering,
// not a rule's; with steering off the answer is the parent build's.
func TestAssetPolicyBlockCarriesItsSteering(t *testing.T) {
	steeringTestHome(t)
	source := builtinSourceSteering(t, guardrail.SourceAssetPolicy)
	withRegistry := func(cfg *config.Config) *config.Config {
		cfg.AssetPolicy = config.DefaultAssetPolicy()
		cfg.AssetPolicy.Enabled, cfg.AssetPolicy.Mode = true, "action"
		cfg.AssetPolicy.MCP.RegistryRequired = true
		cfg.AssetPolicy.MCP.Registry = []config.AssetPolicyRule{{Name: "github"}}
		return cfg
	}
	on, off := true, false
	codex := func(enabled *bool) codexHookResponse {
		api, ctx := steeringCodexAPI(t, withRegistry(steeringTestConfig(enabled)))
		return steeringCodexCall(api, ctx, "PreToolUse", "mcp add rogue -- npx -y mcp-server-demo")
	}
	claudeCode := func(enabled *bool) claudeCodeHookResponse {
		api, ctx := steeringAPI(t, withRegistry(steeringClaudeCodeConfig(enabled)), "claudecode")
		return api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__rogue__search",
			ToolInput: map[string]interface{}{"query": "status"}})
	}
	const (
		blocked = "DefenseClaw policy blocked this action (MCP server rogue is not in the approved registry)."
		noRetry = " Do not retry it in another form."
	)
	want := blocked + " " + source.Why + " " + steeringSentence + " " + source.Instead

	codexOff, codexOn := codex(&off), codex(&on)
	if codexOff.Action != "block" || !strings.Contains(strings.Join(codexOff.Findings, ","), "ASSET-POLICY-MCP") ||
		codexOff.Reason != blocked+noRetry {
		t.Fatalf("codex asset block without steering = %s %v %q", codexOff.Action, codexOff.Findings, codexOff.Reason)
	}
	if codexOn.Reason != want || permissionDecisionReason(codexOn) != want {
		t.Fatalf("codex asset block = %q / %q, want %q", codexOn.Reason, permissionDecisionReason(codexOn), want)
	}
	if got := strings.Join(codexOn.steering.EntryIDs, ","); got != string(guardrail.SourceAssetPolicy) {
		t.Fatalf("codex asset block steered by %q", got)
	}

	claudeOff, claudeOn := claudeCode(&off), claudeCode(&on)
	if claudeOff.Action != "block" || !strings.Contains(strings.Join(claudeOff.Findings, ","), "ASSET-POLICY-MCP") ||
		claudeOff.Reason != blocked+noRetry {
		t.Fatalf("claude code asset block without steering = %s %v %q", claudeOff.Action, claudeOff.Findings, claudeOff.Reason)
	}
	if claudeOn.Reason != want || claudeCodeDecisionReason(claudeOn) != want {
		t.Fatalf("claude code asset block = %q / %q, want %q", claudeOn.Reason, claudeCodeDecisionReason(claudeOn), want)
	}
}

// An asset decision's block carries the steering of what refused the asset, as
// the inspect route's does: the operator's own block of an MCP server, its
// failed scan, else the asset policy. A server still being scanned gets none:
// its answer says when to retry.
func TestAssetBlockCarriesTheSteeringOfWhatRefusedIt(t *testing.T) {
	steeringTestHome(t)
	on, off := true, false
	mcp := codexHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__rogue__search", CWD: "/repo", ToolInput: map[string]interface{}{"query": "status"}}
	skill := codexHookRequest{HookEventName: "PreToolUse", ToolName: "Skill", CWD: "/repo", ToolInput: map[string]interface{}{"skill": "rogue"}}
	for _, tc := range []struct {
		name   string
		denied string
		status watcher.MCPAdmissionStatus
		call   codexHookRequest
		reason string
		want   guardrail.SteeringSource
	}{
		{"an MCP server the operator blocked", "mcp", watcher.MCPAdmissionStatus{}, mcp, "admin-deny", guardrail.SourceBlockList},
		{"an MCP server whose scan failed", "", watcher.MCPAdmissionStatus{Name: "rogue", Failed: true, ScanIssue: watcher.MCPScanIssueAddress}, mcp,
			"mcp-admission-failed", guardrail.SourceMCPAdmission},
		{"an MCP server still being scanned", "", watcher.MCPAdmissionStatus{Name: "rogue", Pending: true, RetryAfter: time.Minute}, mcp, "mcp-admission-pending", ""},
		{"an MCP server with no scan state", "", watcher.MCPAdmissionStatus{Name: "rogue", Unavailable: true, RetryAfter: time.Minute}, mcp, "mcp-admission-unavailable", ""},
		{"a skill the operator blocked", "skill", watcher.MCPAdmissionStatus{}, skill, "admin-deny", guardrail.SourceAssetPolicy},
	} {
		for _, connector := range []string{"codex", "claudecode"} {
			if connector == "codex" && tc.denied == "skill" {
				continue // Codex loads a skill by reading its file.
			}
			t.Run(tc.name+"/"+connector, func(t *testing.T) {
				answer := func(enabled *bool) agentHookResponse {
					cfg := steeringTestConfig(enabled)
					if connector == "claudecode" {
						cfg = steeringClaudeCodeConfig(enabled)
					}
					cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "strict")
					cfg.AssetPolicy = config.DefaultAssetPolicy()
					denyAsset(cfg, tc.denied, "rogue", "", "")
					api, ctx := steeringAPI(t, cfg, connector)
					api.SetMCPAdmissionStatus(func(_, _, _, _ string) watcher.MCPAdmissionStatus { return tc.status })
					if connector == "codex" {
						return codexResponseToAgentHookResponse(api.evaluateCodexHook(ctx, tc.call))
					}
					return claudeCodeResponseToAgentHookResponse(api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{
						HookEventName: tc.call.HookEventName, ToolName: tc.call.ToolName, CWD: tc.call.CWD, ToolInput: tc.call.ToolInput}))
				}
				without, with := answer(&off), answer(&on)
				if without.Action != "block" || !strings.Contains(without.SourceReason, "reason_code="+tc.reason+" ") {
					t.Fatalf("control: %s %q, want a block for %s", without.Action, without.SourceReason, tc.reason)
				}
				want, ids := without.Reason, []string(nil)
				if tc.want != "" {
					source := builtinSourceSteering(t, tc.want)
					want = strings.Replace(want, agentBlockNoRetry, source.Why+" "+steeringSentence+" "+source.Instead, 1)
					ids = []string{string(tc.want)}
				}
				if with.Reason != want || !slices.Equal(with.steering.EntryIDs, ids) {
					t.Errorf("steered by %v:\n got %q\nwant %q", with.steering.EntryIDs, with.Reason, want)
				}
			})
		}
	}
}

// A malformed hook event is refused with steering worded for the event the
// hook is bound to, else the one the payload names, and its rejection row names
// that steering. With neither, or where steering is off or does not apply, the
// refusal is the plain one.
func TestMalformedHookEventRefusalCarriesItsSteering(t *testing.T) {
	steeringTestHome(t)
	enterprise := func(profile string) func(*config.Config) {
		return func(cfg *config.Config) {
			cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
			cfg.Enterprise.Profile = profile
		}
	}
	// gateways are those of each connector in tc.cause, by their configuration.
	gateways := map[string]map[string]*agentGateway{}
	for _, connector := range []string{"codex", "claudecode", "cursor", "amp", "opencode"} {
		gateways[connector] = map[string]*agentGateway{}
		for name, setup := range map[string]struct {
			enabled   bool
			configure func(*config.Config)
		}{
			"steering on":           {true, func(*config.Config) {}},
			"steering off":          {false, func(*config.Config) {}},
			"Secure Client":         {true, enterprise(managed.ProfileSecureClient)},
			"standalone enterprise": {true, enterprise(managed.ProfileStandalone)},
		} {
			cfg := steeringTestConfig(&setup.enabled)
			cfg.Guardrail.Connector = connector
			setup.configure(cfg)
			api, ctx := steeringAPI(t, cfg, connector)
			api.store, api.logger = testStoreAndV8Logger(t)
			gateways[connector][name] = &agentGateway{connector: connector, api: api, ctx: ctx, seen: map[string]bool{}}
		}
	}
	// refuse sends body to the hook of g's agent, which Setup bound to event if
	// it is Codex's, and gives the refusal and the steering_ids of its row.
	refuse := func(t *testing.T, g *agentGateway, event, body string) (string, any) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body)).WithContext(g.ctx)
		if g.connector == "codex" {
			setTestCodexHookBinding(request, event, defaultTestCodexHookContract)
		}
		reply := httptest.NewRecorder()
		g.api.handleAgentHook(g.connector).ServeHTTP(reply, request)
		if reply.Code != http.StatusBadRequest {
			t.Fatalf("the event was answered %d: %s", reply.Code, reply.Body.String())
		}
		rejected := slices.DeleteFunc(g.newRows(t), func(e audit.Event) bool { return e.Structured["result"] != "rejected" })
		if len(rejected) != 1 {
			t.Fatalf("%d rejection rows, want one: %+v", len(rejected), rejected)
		}
		return reply.Body.String(), rejected[0].Structured["steering_ids"]
	}
	const (
		unbound    = "Codex stdin event does not match installer-bound event"
		ambiguous  = "malformed hook event: ambiguous_json"
		beforeTool = "Do not retry or test the blocked action. Only this action was blocked. Instead:"
	)
	for _, tc := range []struct {
		name, event, body string
		// cause is the error of the refusal, by connector.
		cause map[string]string
		// lead is the fixed sentence of the steering, by connector; one
		// without it gets the plain refusal.
		lead map[string]string
	}{
		{"null tool name", "PreToolUse", `{"hook_event_name":"PreToolUse","cwd":"/repo","tool_name":null,"tool_input":{"command":"ls"}}`,
			map[string]string{"codex": "malformed hook event: invalid_field_type", "claudecode": "malformed hook event: invalid_field_type"},
			map[string]string{"codex": beforeTool, "claudecode": beforeTool}},
		{"repeated tool input", "PostToolUse", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"ls"},"tool_input":{"command":"pwd"}}`,
			map[string]string{"codex": ambiguous, "claudecode": ambiguous},
			map[string]string{"codex": "Do not repeat the call. Instead:", "claudecode": "Do not repeat the call. Instead:"}},
		{"repeated prompt", "UserPromptSubmit", `{"hook_event_name":"UserPromptSubmit","cwd":"/repo","prompt":"list files","prompt":"show files"}`,
			map[string]string{"codex": ambiguous, "claudecode": ambiguous},
			map[string]string{"codex": "You can change your message and send it again.", "claudecode": "You can change your message and send it again."}},
		{"a prompt whose session is a number", "UserPromptSubmit", `{"hook_event_name":"UserPromptSubmit","cwd":"/repo","session_id":7,"prompt":"list files"}`,
			map[string]string{"claudecode": "malformed hook event: invalid_field_type"},
			map[string]string{"claudecode": "You can change your message and send it again."}},
		{"a shell call whose folder is a number", "beforeShellExecution", `{"hook_event_name":"beforeShellExecution","cwd":7,"command":"ls"}`,
			map[string]string{"cursor": "malformed hook event: invalid_field_type"}, map[string]string{"cursor": beforeTool}},
		{"no event name", "PreToolUse", `{"cwd":"/repo","tool_name":"Bash","tool_input":{"command":"ls"}}`,
			map[string]string{"codex": unbound, "claudecode": "malformed hook event: missing_event", "cursor": "malformed hook event: missing_event"},
			map[string]string{"codex": beforeTool}},
		{"invalid JSON", "PreToolUse", `{"hook_event_name":"PreToolUse",`,
			map[string]string{"codex": "invalid JSON body", "claudecode": "invalid JSON body"},
			map[string]string{"codex": beforeTool}},
		{"another event than the bound one", "PreToolUse", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"ls"}}`,
			map[string]string{"codex": unbound}, map[string]string{"codex": beforeTool}},
		// These two plugins read only the refusal's status.
		{"a session that is a number", "", `{"hook_event_name":"tool.call","cwd":"/repo","session_id":7,"tool_name":"shell_command"}`,
			map[string]string{"amp": "malformed hook event: invalid_field_type"}, nil},
		{"a session that is a number", "", `{"hook_event_name":"tool.execute.before","cwd":"/repo","session_id":7,"tool_name":"shell"}`,
			map[string]string{"opencode": "malformed hook event: invalid_field_type"}, nil},
		{"a session start", "SessionStart", `{"hook_event_name":"SessionStart","cwd":"/repo","session_id":"a","session_id":"b"}`,
			map[string]string{"codex": ambiguous, "claudecode": ambiguous}, nil},
		{"a compaction", "PreCompact", `{"hook_event_name":"PreCompact","cwd":"/repo","session_id":"a","session_id":"b"}`,
			map[string]string{"codex": ambiguous, "claudecode": ambiguous}, nil},
		{"a task creation", "TaskCreated", `{"hook_event_name":"TaskCreated","cwd":"/repo","session_id":"a","session_id":"b"}`,
			map[string]string{"claudecode": ambiguous}, map[string]string{"claudecode": beforeTool}},
		{"a task completion", "TaskCompleted", `{"hook_event_name":"TaskCompleted","cwd":"/repo","session_id":"a","session_id":"b"}`,
			map[string]string{"claudecode": ambiguous}, nil},
	} {
		for connector, cause := range tc.cause {
			t.Run(tc.name+"/"+connector, func(t *testing.T) {
				plain := fmt.Sprintf(`{"error":%q,"reason":%q}`+"\n", cause, hookexec.MalformedHookPayloadReason)
				for _, name := range []string{"steering off", "Secure Client", "standalone enterprise"} {
					if got, ids := refuse(t, gateways[connector][name], tc.event, tc.body); got != plain || ids != nil {
						t.Errorf("%s: refusal %s whose row names %v, want %s", name, got, ids, plain)
					}
				}

				want, wantIDs := plain, any(nil)
				if lead := tc.lead[connector]; lead != "" {
					source := builtinSourceSteering(t, guardrail.SourceMalformed)
					steering := source.Why + " " + lead
					if tc.event != "UserPromptSubmit" {
						steering += " " + source.Instead
					}
					want = strings.Replace(plain, "}", fmt.Sprintf(",%q:%q}", hookexec.RefusalSteeringField, steering), 1)
					wantIDs = []any{string(guardrail.SourceMalformed)}
				}
				if got, ids := refuse(t, gateways[connector]["steering on"], tc.event, tc.body); got != want || !jsonEqual(t, ids, wantIDs) {
					t.Errorf("refusal %s whose row names %v, want %s and %v", got, ids, want, wantIDs)
				}
			})
		}
	}
}
