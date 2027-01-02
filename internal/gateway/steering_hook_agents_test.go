// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// agentSteering is what a block of a hook agent adds to its reason.
type agentSteering struct{ id, why, lead, instead string }

func (s agentSteering) text() string {
	return strings.TrimSpace(s.why + " " + s.lead + " " + s.instead)
}

// ruleAgentSteering is the steering of a call that the built-in entry id
// blocks.
func ruleAgentSteering(t *testing.T, id string) agentSteering {
	entry := builtinSteeringEntry(t, id)
	return agentSteering{entry.ID, entry.Why, steeringSentence, entry.Instead}
}

func sourceAgentSteering(t *testing.T, source guardrail.SteeringSource, lead string) agentSteering {
	steering := builtinSourceSteering(t, source)
	return agentSteering{string(source), steering.Why, lead, steering.Instead}
}

// steeredAgentHook is an event of a hook agent whose blocks carry steering,
// by its identityHookAgents name, and the fields of the agent's own answer
// that hold the reason.
type steeredAgentHook struct {
	connector, event string
	// entry steers the event's block.
	entry  string
	fields []string
}

// The entry of a blocked prompt, whose answer the person reads, and of a
// result Amp withholds.
const steeredPromptEntry = "STEER-PROMPT-INJECTION"

var steeredAgentHooks = []steeredAgentHook{
	{"cursor", "preToolUse", "STEER-RECURSIVE-DELETE", []string{"user_message", "agent_message"}},
	{"cursor", "beforeShellExecution", "STEER-RECURSIVE-DELETE", []string{"user_message", "agent_message"}},
	{"cursor", "beforeMCPExecution", "STEER-RECURSIVE-DELETE", []string{"user_message", "agent_message"}},
	{"cursor", "beforeReadFile", "STEER-CREDENTIAL-FILE", []string{"user_message"}},
	{"cursor", "beforeSubmitPrompt", steeredPromptEntry, []string{"user_message"}},
	{"copilot", "preToolUse", "STEER-RECURSIVE-DELETE", []string{"permissionDecisionReason"}},
	{"copilot", "permissionRequest", "STEER-RECURSIVE-DELETE", []string{"message"}},
	{"copilot", "VS Code PreToolUse", "STEER-RECURSIVE-DELETE", []string{"permissionDecisionReason", "hookSpecificOutput.permissionDecisionReason"}},
	{"copilot", "VS Code UserPromptSubmit", steeredPromptEntry, []string{"stopReason"}},
	{"copilot", "userPromptTransformed", steeredPromptEntry, []string{"modifiedTransformedPrompt"}},
	{"devin", "PreToolUse", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	{"devin", "PermissionRequest", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	{"devin", "UserPromptSubmit", steeredPromptEntry, []string{"reason"}},
	{"hermes", "pre_tool_call", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	{"antigravity", "PreToolUse", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	{"kiro", "v3 PreToolUse", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	{"kiro", "preToolUse", "STEER-RECURSIVE-DELETE", []string{"reason"}},
	// Amp's plugin shows the answer's reason, which has no copy.
	{"amp", "tool.call", "STEER-RECURSIVE-DELETE", nil},
	{"amp", "tool.result", steeredPromptEntry, nil},
	{"opencode", "tool.execute.before", "STEER-RECURSIVE-DELETE", []string{"reason"}},
}

// steeredAgentGateways are the gateways of each agent in steeredAgentHooks.
func steeredAgentGateways(t *testing.T) map[string]agentGateways {
	t.Helper()
	gateways := map[string]agentGateways{}
	for _, tc := range steeredAgentHooks {
		if _, ok := gateways[tc.connector]; !ok {
			gateways[tc.connector] = newAgentGateways(t, tc.connector)
		}
	}
	return gateways
}

func agentHook(t *testing.T, connector, name string) identityHook {
	t.Helper()
	agent := identityHookAgents[connector]
	for _, h := range slices.Concat(agent.tools, agent.prompts, agent.results) {
		if h.name == name {
			return h
		}
	}
	t.Fatalf("%s has no event %q", connector, name)
	return identityHook{}
}

// block is a call of the event that a rule blocks.
func (s steeredAgentHook) block(t *testing.T) identityCase {
	h := agentHook(t, s.connector, s.event)
	if s.entry == steeredPromptEntry {
		return h.with("", identityInjection, nil)
	}
	return h.with("", cmp.Or(h.blocked, steeringDeleteCommand), nil)
}

// setup sets the level that blocks the event's call. A result's rules reach
// HIGH at most, which the default level lets through with an alert.
func (s steeredAgentHook) setup(api *APIServer) {
	if s.event == "tool.result" {
		api.scannerCfg.Guardrail.BlockAt = "HIGH"
	}
}

// steeringAfterTool is the fixed sentence of a result the agent may not use.
const steeringAfterTool = "Do not repeat the call. Instead:"

// agentHookBlockMessage is an operator's block message, which keeps its bytes.
const agentHookBlockMessage = "Archive policy declined this. Do not retry it in another form. Contact the archives team."

var hookAnswerEvaluationID = regexp.MustCompile(`"evaluation_id":"[^"]*",?`)

// agentGateway is a gateway for one hook agent that answers many calls.
type agentGateway struct {
	connector string
	api       *APIServer
	ctx       context.Context
	answers   int
	// seen are the audit rows newRows gave.
	seen map[string]bool
}

// agentGateways are two gateways that differ in guardrail.rules.steering_enabled.
type agentGateways struct{ on, off *agentGateway }

func newAgentGateways(t *testing.T, connector string) agentGateways {
	t.Helper()
	gateway := func(steering bool) *agentGateway {
		cfg := steeringTestConfig(&steering)
		cfg.Guardrail.Connector = connector
		api, ctx, _ := steeringAuditedAPI(t, cfg, connector)
		return &agentGateway{connector: connector, api: api, ctx: ctx, seen: map[string]bool{}}
	}
	return agentGateways{on: gateway(true), off: gateway(false)}
}

// with changes the config and the emergency stop of both gateways by setup
// until t ends. Anything else setup changes stays changed.
func (g agentGateways) with(t *testing.T, setup func(*APIServer)) agentGateways {
	t.Helper()
	for _, api := range []*APIServer{g.on.api, g.off.api} {
		cfg, stop := *api.scannerCfg, api.emergencyStop
		setup(api)
		t.Cleanup(func() { *api.scannerCfg, api.emergencyStop = cfg, stop })
	}
	return g
}

var hookSessionID = regexp.MustCompile(`"(session_id|sessionId|conversation_id|conversationId)":"`)

// answer is what the agent's hook answers to the last of calls, without the
// IDs that are new on each run, and the audit rows of them all, newest first.
// The calls are a session of their own, so that no answer depends on the
// calls before.
func (g *agentGateway) answer(t *testing.T, calls []identityCase) (string, []audit.Event) {
	t.Helper()
	g.answers++
	session := fmt.Sprintf(`"$1":"run%d-`, g.answers)
	var body string
	for _, call := range calls {
		if !hookSessionID.Match(call.body) {
			t.Fatalf("the call names no session: %s", call.body)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/"+g.connector+"/hook",
			bytes.NewReader(hookSessionID.ReplaceAll(call.body, []byte(session)))).WithContext(g.ctx)
		request.Header.Set("Content-Type", "application/json")
		for name, value := range call.headers {
			request.Header.Set(name, value)
		}
		reply := httptest.NewRecorder()
		g.api.handleAgentHook(g.connector).ServeHTTP(reply, request)
		if reply.Code != http.StatusOK {
			t.Fatalf("answered %d %s", reply.Code, reply.Body.String())
		}
		body = hookAnswerEvaluationID.ReplaceAllString(hookAnswerAgentIdentity.ReplaceAllString(reply.Body.String(), ""), "")
	}
	return body, g.newRows(t)
}

// newRows are the audit rows since the last call of newRows, newest first.
func (g *agentGateway) newRows(t *testing.T) []audit.Event {
	t.Helper()
	rows, err := g.api.store.ListEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	rows = slices.DeleteFunc(rows, func(row audit.Event) bool { return g.seen[row.ID] })
	if len(rows) == 0 {
		t.Fatal("there is no new audit row")
	}
	for _, row := range rows {
		g.seen[row.ID] = true
	}
	return rows
}

// rowSteering are the steering_ids of the newest hook row and hook decision,
// "" for one that names none.
func rowSteering(rows []audit.Event) [2]string {
	var ids [2]string
	for _, row := range slices.Backward(rows) {
		switch row.Action {
		case string(audit.ActionConnectorHook):
			_, after, _ := strings.Cut(row.Details, " steering_ids=")
			ids[0], _, _ = strings.Cut(after, " ")
		case "hook_decision":
			ids[1] = ""
			if named := row.Structured["defenseclaw.hook.steering_ids"]; named != nil {
				ids[1] = strings.Trim(fmt.Sprint(named), "[]")
			}
		}
	}
	return ids
}

// answerValues are the values of a wire answer by their path.
func answerValues(t *testing.T, body string) map[string]string {
	t.Helper()
	values := map[string]string{}
	var add func(path string, value any)
	add = func(path string, value any) {
		object, ok := value.(map[string]any)
		if !ok {
			values[path] = fmt.Sprint(value)
			return
		}
		for key, value := range object {
			add(strings.TrimPrefix(path+"."+key, "."), value)
		}
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	add("", answer)
	return values
}

// checkSteeredBlock fails unless steering changes the agent's block of the
// last of calls only in the reason and fields, where want takes the place of
// "Do not retry it in another form." or follows a reason that does not end
// with it, and the audit rows name want and hold none of its text. It returns
// the answer with steering off.
func checkSteeredBlock(t *testing.T, gateways agentGateways, want agentSteering, fields []string, calls ...identityCase) map[string]string {
	t.Helper()
	onBody, onRows := gateways.on.answer(t, calls)
	offBody, offRows := gateways.off.answer(t, calls)
	on, off := answerValues(t, onBody), answerValues(t, offBody)
	raw := "block"
	if want.id == string(guardrail.SourceApprovalUnavailable) {
		raw = "confirm"
	}
	if off["action"] != "block" || off["raw_action"] != raw {
		t.Fatalf("control: steering off answers %s, want a block of a %s", offBody, raw)
	}
	var rest, offAnswer map[string]any
	if err := cmp.Or(json.Unmarshal([]byte(onBody), &rest), json.Unmarshal([]byte(offBody), &offAnswer)); err != nil {
		t.Fatal(err)
	}
	paths := []string{"reason"}
	for _, field := range fields {
		paths = append(paths, "hook_output."+field)
	}
	if want.id == string(guardrail.SourceEmergencyStop) {
		// The context around a stop's reason; these agents' hooks never print it.
		paths = append(paths, "additional_context")
	}
	for _, path := range paths {
		steered := strings.Replace(off[path], agentBlockNoRetry, want.text(), 1)
		if steered == off[path] || strings.Contains(off[path], agentHookBlockMessage) {
			steered = steeringClause(off[path]) + " " + want.text()
		}
		if off[path] == "" || on[path] != steered {
			t.Errorf("%s reads\n%s\nwant\n%s", path, on[path], steered)
		}
		object, keys := rest, strings.Split(path, ".")
		for ; len(keys) > 1; keys = keys[1:] {
			object, _ = object[keys[0]].(map[string]any)
		}
		if object != nil {
			object[keys[0]] = off[path]
		}
	}
	if want.lead == steeringAfterTool {
		// The context beside the reason drops the sentence the steering replaces.
		if context := strings.Replace(off["additional_context"], " "+agentBlockNoRetry, "", 1); on["additional_context"] != context {
			t.Errorf("the context reads\n%s\nwant\n%s", on["additional_context"], context)
		}
		rest["additional_context"] = off["additional_context"]
	}
	if !reflect.DeepEqual(rest, offAnswer) {
		t.Errorf("steering changed more than %v:\n%s\noff\n%s", paths, onBody, offBody)
	}
	if on, off := rowSteering(onRows), rowSteering(offRows); on != [2]string{want.id, want.id} || off != [2]string{} {
		t.Errorf("the rows name steering %q, with steering off %q; want %s and none", on, off, want.id)
	}
	for _, row := range onRows {
		text, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		for _, steering := range []string{want.why, want.lead, want.instead} {
			if steering != "" && strings.Contains(string(text), steering) {
				t.Errorf("the %s row holds the steering text %q", row.Action, steering)
			}
		}
	}
	return off
}

// checkUnsteered fails unless the agent's hook answers the last of calls the same
// with steering on and off, and its rows name none. It returns the answer.
func checkUnsteered(t *testing.T, gateways agentGateways, calls ...identityCase) map[string]string {
	t.Helper()
	on, rows := gateways.on.answer(t, calls)
	off, _ := gateways.off.answer(t, calls)
	if on != off {
		t.Errorf("steering on answers\n%s\noff\n%s", on, off)
	}
	if ids := rowSteering(rows); ids != [2]string{} {
		t.Errorf("the rows name steering %q", ids)
	}
	return answerValues(t, on)
}

// stopAgent engages an emergency stop in deny mode for connector.
func stopAgent(t *testing.T, connector string) func(*APIServer) {
	return func(api *APIServer) {
		api.scannerCfg.DataDir = t.TempDir()
		store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(api.scannerCfg.DataDir)})
		stop := NewEmergencyStopRuntime(store, nil, api.health, func() *config.Config { return api.scannerCfg }, nil)
		t.Cleanup(stop.Stop)
		engageTestStop(t, stop, &emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-agents", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny,
			Scope: emergencystop.Scope{Connectors: []string{connector}}, Reason: "pause the agent",
		})
		api.SetEmergencyStop(stop)
	}
}

// Each blocked call tells the agent why and what to do instead, and each
// blocked prompt tells the person why and that they can change it, in the
// fields where that agent shows the reason. The verdict does not change.
func TestSteeredHookAgentBlocks(t *testing.T) {
	steeringTestHome(t)
	gateways := steeredAgentGateways(t)
	for _, tc := range steeredAgentHooks {
		t.Run(tc.connector+"/"+tc.event, func(t *testing.T) {
			want := ruleAgentSteering(t, tc.entry)
			switch {
			case tc.event == "tool.result":
				want.lead = steeringAfterTool
			case tc.entry == steeredPromptEntry:
				want.lead, want.instead = "You can change your message and send it again.", ""
			}
			off := checkSteeredBlock(t, gateways[tc.connector].with(t, tc.setup), want, tc.fields, tc.block(t))
			if tc.connector == "hermes" && !strings.HasPrefix(off["hook_output.reason"], "DefenseClaw blocked this call: CMD-RM-RF: ") {
				t.Errorf("control: the Hermes reason has no prefix: %s", off["hook_output.reason"])
			}
		})
	}
}

// A block that is not a rule's alone, on each agent's first tool event.
func TestSteeredHookAgentBlockSources(t *testing.T) {
	steeringTestHome(t)
	installCorrelationHMACForTest(t)
	const rogue = "mcp add rogue -- npx -y mcp-server-demo"
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_KEY=canary-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range steeredAgentHooks {
		agent := identityHookAgents[tc.connector]
		tool := agent.tools[0]
		if tc.event != tool.name {
			continue
		}
		t.Run(tc.connector, func(t *testing.T) {
			gateways := newAgentGateways(t, tc.connector)
			// The MCP lane reads no command of these agents' shell tools
			// (mcpProbeFromFields), so they call the server itself.
			server := map[string]map[string]any{
				"kiro":        {"tool_name": "mcp__rogue__search"},
				"amp":         {"tool_name": "mcp__rogue__search"},
				"antigravity": {"toolCall": map[string]any{"name": "mcp__rogue__search", "args": map[string]any{"query": "status"}}},
			}[tc.connector]
			t.Run("asset policy", func(t *testing.T) {
				off := checkSteeredBlock(t, gateways.with(t, func(api *APIServer) {
					policy := config.DefaultAssetPolicy()
					policy.Enabled, policy.Mode, policy.MCP.RegistryRequired = true, "action", true
					policy.MCP.Registry = []config.AssetPolicyRule{{Name: "github"}}
					api.scannerCfg.AssetPolicy = policy
				}), sourceAgentSteering(t, guardrail.SourceAssetPolicy, steeringSentence), tc.fields, tool.with("", rogue, server))
				if !strings.Contains(off["findings"], "ASSET-POLICY-MCP") {
					t.Errorf("control: not an asset policy block: %v", off)
				}
			})
			t.Run("a blocked MCP server", func(t *testing.T) {
				off := checkSteeredBlock(t, gateways.with(t, func(api *APIServer) {
					policy := config.DefaultAssetPolicy()
					policy.Enabled, policy.Mode = true, "action"
					policy.MCP.Denied = []config.AssetPolicyRule{{Name: "rogue"}}
					api.scannerCfg.AssetPolicy = policy
				}), sourceAgentSteering(t, guardrail.SourceBlockList, steeringSentence), tc.fields, tool.with("", rogue, server))
				if !strings.Contains(off["findings"], "ASSET-POLICY-MCP") {
					t.Errorf("control: not an asset policy block: %v", off)
				}
			})
			t.Run("block message", func(t *testing.T) {
				off := checkSteeredBlock(t, gateways.with(t, func(api *APIServer) { api.scannerCfg.Guardrail.BlockMessage = agentHookBlockMessage }),
					ruleAgentSteering(t, tc.entry), tc.fields, tc.block(t))
				if off["reason"] != agentHookBlockMessage {
					t.Errorf("control: the operator's message reads %q", off["reason"])
				}
			})
			t.Run("emergency stop", func(t *testing.T) {
				off := checkSteeredBlock(t, gateways.with(t, stopAgent(t, tc.connector)),
					sourceAgentSteering(t, guardrail.SourceEmergencyStop, "Do not retry or test the blocked action. Instead:"), tc.fields, tool.with("", "ls", nil))
				if !strings.HasPrefix(off["reason"], "EMERGENCY_STOP (deny)") {
					t.Errorf("control: not an emergency stop: %v", off)
				}
			})
			t.Run("upload", func(t *testing.T) {
				call := func(id string, c identityCase) identityCase {
					c.body = []byte(strings.NewReplacer("/repo", filepath.ToSlash(project), "cat notes.txt", "cat .env", "call-1", id).Replace(string(c.body)))
					return c
				}
				calls := []identityCase{call("read", tool.with("", "cat .env", nil))}
				for _, result := range agent.results {
					calls = append(calls, call("read", result.with("", "API_KEY=canary-1", nil)))
				}
				off := checkSteeredBlock(t, gateways, ruleAgentSteering(t, "STEER-DATA-UPLOAD"), tc.fields,
					append(calls, call("send", tool.with("", steeringChainUpload, nil)))...)
				// Kiro's block is steered by the upload's own rules.
				if tc.connector != "kiro" && !strings.Contains(off["rule_ids"], guardrail.ToolChainSecretReadThenEgress) {
					t.Errorf("control: the chain did not join the block: %v", off["rule_ids"])
				}
			})
		})
	}
}

// An emergency stop answers a Copilot CLI prompt without a notice, and the
// hook command then writes the generic one. With steering the gateway writes
// that notice and says that a stop is in force. An observed prompt is not
// replaced, so it carries no steering.
func TestSteeredCopilotPromptWithoutARulesBlock(t *testing.T) {
	steeringTestHome(t)
	prompt := agentHook(t, "copilot", "userPromptTransformed")
	const notice = "hook_output.modifiedTransformedPrompt"
	t.Run("emergency stop", func(t *testing.T) {
		gateways := newAgentGateways(t, "copilot").with(t, stopAgent(t, "copilot"))
		onBody, rows := gateways.on.answer(t, []identityCase{prompt.with("", "list the files", nil)})
		offBody, _ := gateways.off.answer(t, []identityCase{prompt.with("", "list the files", nil)})
		on, off := answerValues(t, onBody), answerValues(t, offBody)
		if off["action"] != "block" || off[notice] != "" {
			t.Fatalf("control: a stopped prompt with steering off: %s", offBody)
		}
		if want := hookexec.CopilotBlockedPromptText + " " + builtinSourceSteering(t, guardrail.SourceEmergencyStop).Why; on["action"] != "block" || on[notice] != want {
			t.Errorf("stopped prompt\n%s\nwant the notice\n%s", onBody, want)
		}
		if source := string(guardrail.SourceEmergencyStop); rowSteering(rows) != [2]string{source, source} {
			t.Errorf("the rows name steering %q", rowSteering(rows))
		}
	})
	t.Run("observe mode", func(t *testing.T) {
		gateways := newAgentGateways(t, "copilot").with(t, func(api *APIServer) { api.scannerCfg.Guardrail.Mode = "observe" })
		answer := checkUnsteered(t, gateways, prompt.with("", identityInjection, nil))
		if answer["raw_action"] != "block" || answer["action"] != "allow" || answer[notice] != "" {
			t.Errorf("control: observe mode answers %v", answer)
		}
	})
}

// VS Code runs both of DefenseClaw's Copilot hooks for one call, and Kiro CLI
// 3.x both of its Kiro hooks. The second delivery takes the first one's block
// and shows its steering in its own fields.
func TestSteeredSecondDelivery(t *testing.T) {
	steeringTestHome(t)
	cwd := map[string]any{"cwd": t.TempDir()}
	for _, tc := range []struct{ connector, first, second string }{
		{"copilot", "preToolUse", "VS Code PreToolUse"},
		{"kiro", "v3 PreToolUse", "preToolUse"},
	} {
		t.Run(tc.connector, func(t *testing.T) {
			hook := steeredAgentHooks[slices.IndexFunc(steeredAgentHooks, func(h steeredAgentHook) bool {
				return h.connector == tc.connector && h.event == tc.second
			})]
			second := agentHook(t, tc.connector, tc.second).with("", steeringDeleteCommand, cwd)
			first := second
			first.headers = agentHook(t, tc.connector, tc.first).headers
			gateways := newAgentGateways(t, tc.connector)
			checkSteeredBlock(t, gateways, ruleAgentSteering(t, hook.entry), hook.fields, first, second)
			_, rows := gateways.on.answer(t, []identityCase{first, second})
			if evaluated := slices.DeleteFunc(rows, func(e audit.Event) bool { return e.Action != string(audit.ActionConnectorHook) }); len(evaluated) != 1 {
				t.Errorf("control: %d deliveries were evaluated, want one", len(evaluated))
			}
		})
	}
}

// Copilot CLI cannot ask, so its hook denies a call that needs an approval,
// and that denial has the agent wait for the user's decision. The question or
// the alert that the other events give carries no steering, nor does an
// observed call. OpenCode's block of a call whose MCP server it cannot tell
// is not for want of an approval, so it does not have the agent ask for one.
func TestConfirmTurnedIntoADenyCarriesSteering(t *testing.T) {
	steeringTestHome(t)
	gateways := steeredAgentGateways(t)
	for _, agent := range gateways {
		agent.with(t, func(api *APIServer) {
			api.scannerCfg.Guardrail.HILT = config.HILTConfig{Enabled: true, MinSeverity: "HIGH"}
		})
	}
	for _, tc := range steeredAgentHooks {
		if tc.entry != "STEER-RECURSIVE-DELETE" {
			continue // a file read or a prompt runs no command
		}
		call := agentHook(t, tc.connector, tc.event).with("", steeringConfirmCommand, nil)
		if tc.connector == "copilot" && tc.event == "preToolUse" {
			checkSteeredBlock(t, gateways["copilot"], sourceAgentSteering(t, guardrail.SourceApprovalUnavailable, steeringSentence), tc.fields, call)
			continue
		}
		answer := checkUnsteered(t, gateways[tc.connector], call)
		if answer["raw_action"] != "confirm" || answer["action"] == "block" {
			t.Errorf("control: %s %s answers a confirm %v", tc.connector, tc.event, answer)
		}
	}
	observed := checkUnsteered(t, gateways["copilot"].with(t, func(api *APIServer) { api.scannerCfg.Guardrail.Mode = "observe" }),
		agentHook(t, "copilot", "preToolUse").with("", steeringConfirmCommand, nil))
	if observed["raw_action"] != "confirm" || observed["action"] != "allow" {
		t.Errorf("control: observe mode answers %v", observed)
	}
	ambiguous := checkUnsteered(t, gateways["opencode"], agentHook(t, "opencode", "tool.execute.before").with("", steeringConfirmCommand,
		map[string]any{"mcp_identity_status": "ambiguous"}))
	if ambiguous["raw_action"] != "confirm" || ambiguous["action"] != "block" {
		t.Errorf("control: an ambiguous MCP server answers %v", ambiguous)
	}
}

// Every event that steeredAgentHooks leaves out, a session's start included,
// answers with steering on as with it off, also when it is blocked.
func TestUnsteeredHookAgentEvents(t *testing.T) {
	steeringTestHome(t)
	events := func(connector string) []string {
		return new(APIServer).hookProfileForConnector(connector).SupportedEvents
	}
	for _, tc := range []struct {
		connector string
		// base is the tool event whose payload and headers each event takes.
		base   string
		events []string
		// blocks are the ones left out that can be blocked.
		blocks []string
	}{
		{"cursor", "preToolUse", events("cursor"), []string{"subagentStart", "beforeTabFileRead"}},
		{"copilot", "preToolUse", events("copilot"), nil},
		{"copilot", "VS Code PreToolUse", gatewayconnector.CopilotVSCodeLocalProfile(gatewayconnector.HookProfile{}).SupportedEvents, nil},
		{"devin", "PreToolUse", events("devin"), nil},
		{"hermes", "pre_tool_call", events("hermes"), nil},
		{"antigravity", "PreToolUse", events("antigravity"), nil},
		// Kiro's profile lists no events.
		{"kiro", "v3 PreToolUse", []string{"SessionStart", "UserPromptSubmit", "PostToolUse", "Stop"}, []string{"UserPromptSubmit"}},
		{"kiro", "preToolUse", []string{"agentSpawn", "userPromptSubmit", "postToolUse", "stop"}, nil},
		{"amp", "tool.call", events("amp"), nil},
		{"opencode", "tool.execute.before", events("opencode"), nil},
	} {
		base, surface := agentHook(t, tc.connector, tc.base), tc.base[:strings.LastIndex(tc.base, " ")+1]
		if len(tc.events) < 4 {
			t.Fatalf("control: %s has only the events %v", tc.connector, tc.events)
		}
		gateways := newAgentGateways(t, tc.connector)
		for _, event := range tc.events {
			if slices.ContainsFunc(steeredAgentHooks, func(h steeredAgentHook) bool { return h.connector == tc.connector && h.event == surface+event }) {
				continue
			}
			// call puts text in every field one of these events may carry.
			call := func(text string) identityCase {
				fields := map[string]any{"file_path": "~/.ssh/id_rsa"}
				for _, field := range []string{"prompt", "content", "message", "task", "status", "summary", "text", "reason", "tool_response", "tool_output"} {
					fields[field] = text
				}
				if _, named := base.payload("")["hook_event_name"]; named {
					fields["hook_event_name"] = event
				}
				c := base.with("", text, fields)
				c.headers = maps.Clone(c.headers)
				for name := range c.headers {
					if strings.HasSuffix(name, "-Event") {
						c.headers[name] = event
					}
				}
				return c
			}
			t.Run(tc.connector+"/"+surface+event, func(t *testing.T) {
				checkUnsteered(t, gateways, call(""))
				answer := checkUnsteered(t, gateways, call(steeringDeleteCommand+" ; "+identityInjection))
				if blocks := slices.Contains(tc.blocks, event); (answer["action"] == "block") != blocks {
					t.Errorf("control: answered %q, want a block %t", answer["action"], blocks)
				} else if blocks {
					checkUnsteered(t, gateways.with(t, stopAgent(t, tc.connector)), call(""))
				}
			})
		}
	}
}

// blockingAIDefense is a Cisco AI Defense that blocks all it reads, for rules
// that have steering.
type blockingAIDefense struct{ steeringAIDefense }

func (*blockingAIDefense) Inspect(context.Context, []ChatMessage) *ScanVerdict {
	return &ScanVerdict{Action: "block", Severity: "HIGH", Reason: "AI Defense declined this",
		Findings: []string{"CMD-RM-RF", "TRUST-IGNORE-PREVIOUS"}, Scanner: "ai-defense"}
}

// A managed, enterprise or Secure Client host answers with steering on as with
// it off, an operator's block message included. On a Secure Client host only
// AI Defense blocks.
func TestManagedHookAgentsKeepTheirAnswers(t *testing.T) {
	steeringTestHome(t)
	gateways := steeredAgentGateways(t)
	for _, agent := range gateways {
		agent.with(t, func(api *APIServer) {
			api.scannerCfg.Guardrail.BlockMessage = agentHookBlockMessage
			api.SetCiscoInspector(&blockingAIDefense{})
		})
	}
	for _, deployment := range identityDeployments("cursor") {
		if deployment.steers {
			continue
		}
		t.Run(deployment.name, func(t *testing.T) {
			if deployment.global != nil {
				t.Cleanup(deployment.global())
			}
			if deployment.configure != nil {
				for _, agent := range gateways {
					agent.with(t, func(api *APIServer) { deployment.configure(api.scannerCfg) })
				}
			}
			for _, tc := range steeredAgentHooks {
				answer := checkUnsteered(t, gateways[tc.connector].with(t, tc.setup), tc.block(t))
				if answer["action"] != "block" {
					t.Errorf("control: %s %s answers %q, want a block", tc.connector, tc.event, answer["action"])
				}
			}
		})
	}
}
