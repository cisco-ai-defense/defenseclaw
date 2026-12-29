// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// aidManagedMessage is one message of a defense_claw request body.
type aidManagedMessage struct {
	Role    string `json:"role"`
	Content struct {
		Text string `json:"text"`
	} `json:"content"`
	ToolCallID string `json:"tool_call_id"`
	ToolCalls  []struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

// managedAIDHookRun is what one hook request sent to AID, in order, with what
// the gateway logged while it ran.
type managedAIDHookRun struct {
	bodies [][]byte
	log    string
}

// messages decodes the only AID request of the run.
func (run managedAIDHookRun) messages(t *testing.T) ([]json.RawMessage, []aidManagedMessage) {
	t.Helper()
	if len(run.bodies) != 1 {
		t.Fatalf("AID requests = %d, want 1 (log=%q)", len(run.bodies), run.log)
	}
	var wire struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(run.bodies[0], &wire); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, run.bodies[0])
	}
	decoded := make([]aidManagedMessage, len(wire.Messages))
	for i, raw := range wire.Messages {
		if err := json.Unmarshal(raw, &decoded[i]); err != nil {
			t.Fatalf("message %d: %v (%s)", i, err, raw)
		}
	}
	return wire.Messages, decoded
}

// newManagedAIDHookServer is a managed_enterprise API server whose defense_claw
// client records every body AID receives.
func newManagedAIDHookServer(t *testing.T, connectorName string) (*APIServer, func() [][]byte) {
	t.Helper()
	installCorrelationHMACForTest(t)
	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow","rules":[]}`)
	}))
	t.Cleanup(srv.Close)
	client := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, newFakeCloudProvider("cmid-token-1"))
	if client == nil {
		t.Fatal("expected managed client")
	}
	a := managedHookServer(client)
	a.scannerCfg.Guardrail.Connector = connectorName
	a.scannerCfg.Guardrail.Mode = "action"
	return a, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		out := append([][]byte(nil), bodies...)
		bodies = nil
		return out
	}
}

// runManagedAIDHook sends payload through the connector's own hook route in
// managed_enterprise and returns what reached AID.
func runManagedAIDHook(
	t *testing.T,
	connectorName string,
	payload map[string]interface{},
	headers map[string]string,
) managedAIDHookRun {
	t.Helper()
	a, bodies := newManagedAIDHookServer(t, connectorName)
	return runManagedAIDHookOn(t, a, bodies, connectorName, payload, headers)
}

func runManagedAIDHookOn(
	t *testing.T,
	a *APIServer,
	bodies func() [][]byte,
	connectorName string,
	payload map[string]interface{},
	headers map[string]string,
) managedAIDHookRun {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	code, responseBody := 0, ""
	log := captureStderr(t, func() {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/"+connectorName+"/hook", bytes.NewReader(raw))
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		response := httptest.NewRecorder()
		a.handleAgentHook(connectorName).ServeHTTP(response, request)
		code, responseBody = response.Code, response.Body.String()
	})
	if code != http.StatusOK {
		t.Fatalf("hook status=%d body=%s", code, responseBody)
	}
	return managedAIDHookRun{bodies: bodies(), log: log}
}

// postToolUseFromGolden is the connector's golden PreToolUse turned into the
// PostToolUse of the same call, reporting output as the agent does: Claude
// Code and Codex as tool_response, Cursor as tool_output.
func postToolUseFromGolden(t *testing.T, connectorName string, output interface{}) map[string]interface{} {
	t.Helper()
	payload := loadGoldenHookPayload(t, connectorName, "pre_tool_block")
	switch connectorName {
	case "cursor":
		payload["hook_event_name"] = "postToolUse"
		payload["tool_output"] = output
	default:
		payload["hook_event_name"] = "PostToolUse"
		payload["tool_response"] = output
	}
	return payload
}

func codexAIDHookHeaders(event string) map[string]string {
	return map[string]string{
		"X-DefenseClaw-Hook-Event":    event,
		"X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract,
	}
}

// managedTextMessage is the user message the managed lane sends for text.
func managedTextMessage(t *testing.T, text string) []byte {
	t.Helper()
	want, err := json.Marshal(map[string]interface{}{
		"role":    "user",
		"content": map[string]interface{}{"text": text},
	})
	if err != nil {
		t.Fatal(err)
	}
	return want
}

// The Secure Client connectors' PostToolUse, through their own hook routes in
// managed_enterprise, as the defense_claw endpoint receives it: the call the
// output answers, then the tool message with the same id and the output, once
// and last. No user message carries a copy of the output.
func TestHookManagedAIDOnly_SecureClientPostToolUseWire(t *testing.T) {
	for _, test := range []struct {
		connector string
		tool      string
		headers   map[string]string
		output    interface{}
		// text is the output as the tool message carries it.
		text   string
		extra  map[string]interface{}
		wantID string
	}{
		{
			// An object output goes as its string leaves alone, not followed
			// by its JSON as the text path sends it.
			connector: "claudecode",
			tool:      "Bash",
			output:    map[string]interface{}{"stdout": "total 0", "stderr": "", "interrupted": false},
			text:      "total 0",
			extra:     map[string]interface{}{"tool_use_id": "toolu_01PostWire"},
			wantID:    "toolu_01PostWire",
		},
		{
			connector: "codex",
			tool:      "shell",
			headers:   codexAIDHookHeaders("PostToolUse"),
			output:    "total 0",
			text:      "total 0",
			extra:     map[string]interface{}{"tool_use_id": "call_codex_post"},
			wantID:    "call_codex_post",
		},
		{
			connector: "cursor",
			tool:      "run_terminal_cmd",
			output:    "total 0",
			text:      "total 0",
		},
	} {
		t.Run(test.connector, func(t *testing.T) {
			payload := postToolUseFromGolden(t, test.connector, test.output)
			for key, value := range test.extra {
				payload[key] = value
			}
			run := runManagedAIDHook(t, test.connector, payload, test.headers)
			raw, messages := run.messages(t)
			if len(messages) != 2 {
				t.Fatalf("messages = %d, want the tool call and the tool message (body=%s)", len(messages), run.bodies[0])
			}
			call, result := messages[0], messages[1]
			if call.Role != "assistant" || call.Content.Text != "" || len(call.ToolCalls) != 1 {
				t.Fatalf("first message = %s, want one assistant tool call with empty text", raw[0])
			}
			if !bytes.Contains(raw[0], []byte(`"content":{"text":""}`)) {
				t.Errorf("assistant content = %s, want {\"text\":\"\"}", raw[0])
			}
			toolCall := call.ToolCalls[0]
			if toolCall.Type != "function" || toolCall.Function.Name != test.tool ||
				toolCall.Function.Arguments != `{"command":"rm -rf /"}` {
				t.Errorf("tool call = %+v, want function %q with the tool input as a JSON string", toolCall, test.tool)
			}
			switch {
			case test.wantID != "" && toolCall.ID != test.wantID:
				t.Errorf("id = %q, want the agent's id %q", toolCall.ID, test.wantID)
			case test.wantID == "" && !strings.HasPrefix(toolCall.ID, "dc-"):
				t.Errorf("id = %q, want a \"dc-\" id when the agent reported none", toolCall.ID)
			}
			if result.Role != "tool" || result.ToolCallID != toolCall.ID || result.Content.Text != test.text {
				t.Errorf("last message = %s, want the tool message answering %q with %q", raw[1], toolCall.ID, test.text)
			}
			if bytes.Contains(run.bodies[0], []byte(`"role":"user"`)) || bytes.Contains(run.bodies[0], []byte(`interrupted`)) {
				t.Errorf("body = %s, want no user message and no JSON copy of the output", run.bodies[0])
			}
			if !strings.Contains(run.log, "[aid] Tool output sent as a tool message: connector="+test.connector) {
				t.Errorf("log = %q, want the tool-message line", run.log)
			}
		})
	}
}

// The tool-message form follows the hook contract the dispatcher resolved: the
// same PostToolUse goes out as the tool call and tool message under a contract
// that declares the tool call and the tool_result surface, and as the text
// alone, the user message sent before, under a profile with no declaration or
// with the tool call alone.
func TestHookManagedAIDOnly_ToolResultFollowsResolvedContract(t *testing.T) {
	for _, test := range []struct {
		connector string
		headers   map[string]string
	}{
		{connector: "claudecode"},
		{connector: "codex", headers: codexAIDHookHeaders("PostToolUse")},
	} {
		t.Run(test.connector, func(t *testing.T) {
			a, bodies := newManagedAIDHookServer(t, test.connector)
			payload := postToolUseFromGolden(t, test.connector, "total 0")
			payload["tool_use_id"] = "toolu_contract"
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			resolved := a.hookProfileForConnector(test.connector)
			if !connector.HookProfileCarriesAIDToolResult(resolved) {
				t.Fatalf("%s resolved contract %q does not declare the tool result", test.connector, resolved.ContractID)
			}
			undeclared := resolved
			undeclared.AIDWireVersion = ""
			toolCallOnly := resolved
			toolCallOnly.AIDSurfaces = []string{connector.AIDSurfacePrompt, connector.AIDSurfaceToolCall}
			send := func(profile connector.HookProfile) []json.RawMessage {
				t.Helper()
				request := httptest.NewRequest(http.MethodPost, "/api/v1/"+test.connector+"/hook", bytes.NewReader(raw))
				for key, value := range test.headers {
					request.Header.Set(key, value)
				}
				req := normalizeAgentHookRequestWithProfile(test.connector, payload, profile)
				_ = hookRuntimeForProfile(profile).Evaluate(a, request.Context(), req, raw, payload)
				messages, _ := managedAIDHookRun{bodies: bodies()}.messages(t)
				return messages
			}
			if declared := send(resolved); len(declared) != 2 {
				t.Fatalf("declared messages = %d, want 2", len(declared))
			}
			for name, profile := range map[string]connector.HookProfile{"undeclared": undeclared, "tool call only": toolCallOnly} {
				got := send(profile)
				if len(got) != 1 || !bytes.Equal(got[0], managedTextMessage(t, "total 0")) {
					t.Errorf("%s: messages = %s, want the text alone", name, got)
				}
			}
		})
	}
	// The shared agent hook reads the declaration from the same contract.
	a := managedHookServer(&stubAIDInspector{})
	profile := a.hookProfileForConnector("cursor")
	req := normalizeAgentHookRequestWithProfile("cursor", postToolUseFromGolden(t, "cursor", "total 0"), profile)
	if call := agentHookAIDToolResultCall(req, profile); !call.aidToolCallDeclared {
		t.Errorf("cursor-hooks-v1 call = %+v, want declared", call)
	}
	profile.AIDSurfaces = []string{connector.AIDSurfacePrompt, connector.AIDSurfaceToolCall}
	if call := agentHookAIDToolResultCall(req, profile); call.aidToolCallDeclared {
		t.Error("a contract without the tool_result surface declared the tool result")
	}
}

// A PostToolUse answers its PreToolUse with the same id: the agent's when it
// reports one, else the "dc-" id derived from the same name and arguments, and
// the arguments travel encoded the same way.
func TestHookAIDToolResult_IDMatchesPreToolUse(t *testing.T) {
	for _, test := range []struct {
		name      string
		connector string
		event     string
		id        string
	}{
		{"claudecode reported", "claudecode", "PostToolUse", "toolu_01Match"},
		{"claudecode derived", "claudecode", "PostToolUse", ""},
		{"codex reported", "codex", "PostToolUse", "call_codex_match"},
		{"codex derived", "codex", "PostToolUse", ""},
		{"cursor reported", "cursor", "postToolUse", "cursor_tool_match"},
		{"cursor derived", "cursor", "postToolUse", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			pre := loadGoldenHookPayload(t, test.connector, "pre_tool_block")
			post := postToolUseFromGolden(t, test.connector, "total 0")
			if test.id != "" {
				pre["tool_use_id"], post["tool_use_id"] = test.id, test.id
			}
			var preHeaders, postHeaders map[string]string
			if test.connector == "codex" {
				preHeaders, postHeaders = codexAIDHookHeaders("PreToolUse"), codexAIDHookHeaders("PostToolUse")
			}
			_, preMessages := runManagedAIDHook(t, test.connector, pre, preHeaders).messages(t)
			_, postMessages := runManagedAIDHook(t, test.connector, post, postHeaders).messages(t)
			if len(preMessages) != 2 || len(postMessages) != 2 ||
				len(preMessages[0].ToolCalls) != 1 || len(postMessages[0].ToolCalls) != 1 {
				t.Fatalf("PreToolUse %+v, PostToolUse %+v: want a tool call in each", preMessages, postMessages)
			}
			preCall, postCall := preMessages[0].ToolCalls[0], postMessages[0].ToolCalls[0]
			if preCall != postCall {
				t.Errorf("PostToolUse call = %+v, want the PreToolUse call %+v", postCall, preCall)
			}
			if postMessages[1].ToolCallID != preCall.ID {
				t.Errorf("tool_call_id = %q, want %q", postMessages[1].ToolCallID, preCall.ID)
			}
			switch {
			case test.id != "" && preCall.ID != test.id:
				t.Errorf("id = %q, want the agent's %q", preCall.ID, test.id)
			case test.id == "" && !strings.HasPrefix(preCall.ID, "dc-"):
				t.Errorf("id = %q, want a derived dc- id", preCall.ID)
			}
		})
	}
}

// Each reason a tool output goes to AID as text alone has its own name, in the
// order the carry check applies them. Only events that carry one call's output
// are tool outputs.
func TestToolResultNotCarriedReason(t *testing.T) {
	call := func(edit func(*ToolInspectRequest)) *ToolInspectRequest {
		req := &ToolInspectRequest{
			Tool: "Bash", Args: json.RawMessage(`{"command":"ls"}`), Direction: "tool_call",
			aidToolCallDeclared: true, hookEvent: "PostToolUse",
		}
		if edit != nil {
			edit(req)
		}
		return req
	}
	result := func(of *ToolInspectRequest, segment bool) *ToolInspectRequest {
		return &ToolInspectRequest{Tool: "message", Content: "total 0", Direction: "tool_result", toolResultOf: of, toolResultSegment: segment}
	}
	event := func(name string) *ToolInspectRequest {
		return call(func(r *ToolInspectRequest) { r.hookEvent = name })
	}
	for _, test := range []struct {
		name string
		req  *ToolInspectRequest
		want string
	}{
		{"nil", nil, "not_a_tool_output"},
		{"no call", result(nil, false), "not_a_tool_output"},
		{"cursor file edit", result(event("afterFileEdit"), false), "not_a_tool_output"},
		{"cursor agent response", result(event("afterAgentResponse"), false), "not_a_tool_output"},
		{"cursor agent thought", result(event("afterAgentThought"), false), "not_a_tool_output"},
		{"hermes model response", result(event("post_llm_call"), false), "not_a_tool_output"},
		{"amp agent end", result(event("agent.end"), false), "not_a_tool_output"},
		{"permission denied", result(event("PermissionDenied"), false), "not_a_tool_output"},
		{"batch", result(event("PostToolBatch"), false), "not_a_tool_output"},
		{"undeclared", result(call(func(r *ToolInspectRequest) { r.aidToolCallDeclared = false }), false), "contract_undeclared"},
		{"envelope", result(call(func(r *ToolInspectRequest) { r.toolArgsAreHookEnvelope = true }), false), "hook_envelope_args"},
		{"placeholder", result(call(func(r *ToolInspectRequest) { r.Tool, r.toolNameIsLabel = "tool", true }), false), "placeholder_tool_name"},
		{"blank", result(call(func(r *ToolInspectRequest) { r.Tool = " " }), false), "blank_tool_name"},
		{"absent args", result(call(func(r *ToolInspectRequest) { r.Args, r.toolArgsAbsent = json.RawMessage(`{}`), true }), false), "args_absent"},
		{"null args", result(call(func(r *ToolInspectRequest) { r.Args = json.RawMessage(`null`) }), false), "args_not_object"},
		{"string args", result(call(func(r *ToolInspectRequest) { r.Args = json.RawMessage(`"ls"`) }), false), "args_not_object"},
		{"carried", result(call(nil), false), ""},
		{"segment", result(call(nil), true), ""},
		{"failure", result(event("PostToolUseFailure"), false), ""},
		{"cursor carried", result(event("postToolUse"), false), ""},
		{"cursor failure", result(event("postToolUseFailure"), false), ""},
		{"cursor shell result", result(event("afterShellExecution"), false), ""},
		{"cursor mcp result", result(event("afterMCPExecution"), false), ""},
		{"hermes tool result", result(event("post_tool_call"), false), ""},
		{"opencode tool result", result(event("tool.execute.after"), false), ""},
		{"amp tool result", result(event("tool.result"), false), ""},
	} {
		if got := toolResultNotCarriedReason(test.req); got != test.want {
			t.Errorf("%s: reason=%q want %q", test.name, got, test.want)
		}
	}
}

// The gateway log says how each tool output went to AID: as a tool message
// with the name, id, argument keys, part and message order, or as text alone
// with the reason. It never carries the output or argument values. An output
// that is not sent, or an event that carries no tool output, writes no line.
func TestHookManagedAIDOnly_LogsToolResultWire(t *testing.T) {
	a := managedHookServer(&stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE"}})
	const argValue, outputValue = "s3cr3t-arg-value", "s3cr3t-output-value"
	call := func(edit func(*ToolInspectRequest)) *ToolInspectRequest {
		req := &ToolInspectRequest{
			Tool: "Bash", Args: json.RawMessage(`{"command":"echo ` + argValue + `","cwd":"/tmp"}`),
			Direction: "tool_call", Connector: "claudecode", toolUseID: "toolu_01Log",
			aidToolCallDeclared: true, hookEvent: "PostToolUse",
		}
		if edit != nil {
			edit(req)
		}
		return req
	}
	inspect := func(of *ToolInspectRequest, content string) string {
		return captureStderr(t, func() {
			_ = a.inspectMessageContent(t.Context(), &ToolInspectRequest{
				Tool: "message", Content: content, Direction: "tool_result", Connector: "claudecode", toolResultOf: of,
			})
		})
	}
	carried := inspect(call(nil), outputValue)
	const wantCarried = `[aid] Tool output sent as a tool message: connector=claudecode event=PostToolUse tool="Bash" id="toolu_01Log" (agent) arg_keys=["command" "cwd"] part=whole wire=chat-tool-calls-v1 messages=[assistant:tool_calls, tool:text]`
	if !strings.Contains(carried, wantCarried) {
		t.Errorf("log = %q, want %q", carried, wantCarried)
	}
	derived := inspect(call(func(r *ToolInspectRequest) { r.toolUseID = "" }), outputValue)
	if !strings.Contains(derived, `id="dc-`) || !strings.Contains(derived, "(derived)") {
		t.Errorf("log = %q, want a dc- id marked derived", derived)
	}
	textOnly := inspect(call(func(r *ToolInspectRequest) { r.aidToolCallDeclared = false }), outputValue)
	const wantText = `[aid] Tool output sent as text only: connector=claudecode event=PostToolUse tool="Bash" reason=contract_undeclared`
	if !strings.Contains(textOnly, wantText) {
		t.Errorf("log = %q, want %q", textOnly, wantText)
	}
	label := inspect(call(func(r *ToolInspectRequest) { r.Tool, r.toolNameIsLabel = "tool", true }), outputValue)
	if !strings.Contains(label, `tool=<none> reason=placeholder_tool_name`) {
		t.Errorf("log = %q, want the label shown as <none>", label)
	}
	for _, log := range []string{carried, derived, textOnly, label} {
		if strings.Contains(log, argValue) || strings.Contains(log, outputValue) {
			t.Fatalf("log carries an argument or output value: %q", log)
		}
	}
	for name, log := range map[string]string{
		"blank output":     inspect(call(nil), " \n"),
		"agent response":   inspect(call(func(r *ToolInspectRequest) { r.hookEvent = "afterAgentResponse" }), outputValue),
		"denial":           inspect(call(func(r *ToolInspectRequest) { r.hookEvent = "PermissionDenied" }), outputValue),
		"no call answered": inspect(nil, outputValue),
	} {
		if strings.Contains(log, "[aid] Tool output") {
			t.Errorf("%s logged a tool-output line: %q", name, log)
		}
	}
	a.scannerCfg.CiscoAIDefense.ScanHookSurface = boolPtrForAIDLogTest(false)
	if off := inspect(call(nil), outputValue); strings.Contains(off, "[aid] Tool output") {
		t.Errorf("hook surface off still logged: %q", off)
	}
}

// The proxy lane sends AID a provider's history as role and content only: a
// tool message's id is cleared with the calls, now that both clients send an
// id when it is set, and the caller's messages are left as they were.
func TestProxyAIDLane_ToolCallIDsStayLocal(t *testing.T) {
	history := []ChatMessage{
		{Role: "assistant", ToolCalls: json.RawMessage(`[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{}"}}]`)},
		{Role: "tool", Content: "22C", ToolCallID: "call_1"},
		{Role: "user", Content: "thanks"},
	}
	before := append([]ChatMessage(nil), history...)
	stub := &stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE"}}
	_ = inspectCisco(t.Context(), stub, history)
	for i, message := range stub.messages {
		if len(message.ToolCalls) != 0 || message.ToolCallID != "" {
			t.Errorf("message %d = %+v, want no tool fields", i, message)
		}
		if message.Role != history[i].Role || message.Content != history[i].Content {
			t.Errorf("message %d = %+v, want role and content kept", i, message)
		}
	}
	for i := range history {
		if history[i].ToolCallID != before[i].ToolCallID || !bytes.Equal(history[i].ToolCalls, before[i].ToolCalls) {
			t.Fatalf("caller message %d mutated: %+v", i, history[i])
		}
	}
}

// A failed call's output is its error: it goes as the tool message answering
// the call, the error then its details. A refusal and a batch carry no output
// of one call: each goes as the text alone, as before, and logs no tool-output
// line.
func TestHookManagedAIDOnly_ToolOutputEvents(t *testing.T) {
	for _, test := range []struct {
		name      string
		connector string
		edit      func(map[string]interface{})
		// output is the tool message's text; "" when the text goes alone.
		output string
	}{
		{"claudecode failure", "claudecode", func(p map[string]interface{}) {
			p["hook_event_name"] = "PostToolUseFailure"
			p["error"] = "exit status 1"
			p["error_details"] = "rm: /: Operation not permitted"
		}, "exit status 1\nrm: /: Operation not permitted"},
		{"cursor failure", "cursor", func(p map[string]interface{}) {
			p["hook_event_name"] = "postToolUseFailure"
			p["error_message"] = "exit status 1"
		}, "exit status 1"},
		{"claudecode denied", "claudecode", func(p map[string]interface{}) {
			p["hook_event_name"] = "PermissionDenied"
			p["error"] = "denied by the auto-mode classifier"
		}, ""},
		{"claudecode batch", "claudecode", func(p map[string]interface{}) {
			p["hook_event_name"] = "PostToolBatch"
			p["tool_calls"] = []interface{}{map[string]interface{}{"tool_name": "Bash", "tool_use_id": "toolu_1"}}
		}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := loadGoldenHookPayload(t, test.connector, "pre_tool_block")
			payload["tool_use_id"] = "toolu_failed"
			test.edit(payload)
			run := runManagedAIDHook(t, test.connector, payload, nil)
			raw, messages := run.messages(t)
			if test.output == "" {
				if len(messages) != 1 || messages[0].Role != "user" || messages[0].Content.Text == "" {
					t.Fatalf("messages = %s, want the text alone", raw)
				}
				if bytes.Contains(run.bodies[0], []byte(`"tool_call_id"`)) || bytes.Contains(run.bodies[0], []byte(`"tool_calls"`)) {
					t.Fatalf("body carries tool fields: %s", run.bodies[0])
				}
				if strings.Contains(run.log, "[aid] Tool output") {
					t.Errorf("log = %q, want no tool-output line", run.log)
				}
				return
			}
			if len(messages) != 2 || len(messages[0].ToolCalls) != 1 || messages[0].ToolCalls[0].ID != "toolu_failed" {
				t.Fatalf("messages = %s, want the call toolu_failed and its tool message", raw)
			}
			if messages[1].Role != "tool" || messages[1].ToolCallID != "toolu_failed" || messages[1].Content.Text != test.output {
				t.Errorf("tool message = %s, want the error %q answering toolu_failed", raw[1], test.output)
			}
			if !strings.Contains(run.log, "[aid] Tool output sent as a tool message: connector="+test.connector) {
				t.Errorf("log = %q, want the tool-message line", run.log)
			}
		})
	}
}

// Output the adapter split by provenance goes to AID in parts, as before, and
// each part goes as the tool message answering the same call: the parts do not
// overlap, so the output is still sent once. When the split fails, the whole
// output goes in one request with the output once.
func TestHookManagedAIDOnly_SegmentedToolResultCarriesEachPart(t *testing.T) {
	const fallback, output = "source line\nstatus line\n{\"stdout\":\"source line\\nstatus line\"}", "source line\nstatus line"
	const source, untrusted = "source line", "status line"
	for _, test := range []struct {
		connector string
		id        string
		split     func(a *APIServer, ctx context.Context, ok bool) *ToolInspectVerdict
	}{
		{"claudecode", "toolu_split", func(a *APIServer, ctx context.Context, ok bool) *ToolInspectVerdict {
			call := a.claudeCodeAIDToolResultCall(ctx, claudeCodeHookRequest{
				HookEventName: "PostToolUse", ToolName: "Bash", ToolUseID: "toolu_split",
				ToolInput: map[string]interface{}{"command": "git status"}, aidToolResultDeclared: true,
			})
			return a.inspectClaudeCodeSegmentedToolResult(ctx, fallback, output, source, untrusted, ok, call)
		}},
		{"codex", "call_split", func(a *APIServer, ctx context.Context, ok bool) *ToolInspectVerdict {
			call := a.codexAIDToolResultCall(ctx, codexHookRequest{
				HookEventName: "PostToolUse", ToolName: "shell", ToolUseID: "call_split",
				ToolInput: map[string]interface{}{"command": "git status"}, aidToolResultDeclared: true,
			})
			return a.inspectCodexSegmentedToolResult(ctx, fallback, output, source, untrusted, ok, call)
		}},
	} {
		t.Run(test.connector, func(t *testing.T) {
			a, bodies := newManagedAIDHookServer(t, test.connector)
			log := captureStderr(t, func() { _ = test.split(a, t.Context(), true) })
			parts := bodies()
			if len(parts) != 2 {
				t.Fatalf("AID requests = %d, want one per part", len(parts))
			}
			var calls []string
			for i, want := range []string{source, untrusted} {
				raw, messages := managedAIDHookRun{bodies: parts[i : i+1]}.messages(t)
				if len(messages) != 2 || len(messages[0].ToolCalls) != 1 || messages[0].ToolCalls[0].ID != test.id ||
					messages[1].Role != "tool" || messages[1].ToolCallID != test.id || messages[1].Content.Text != want {
					t.Fatalf("part %d = %s, want the call %s and the tool message %q", i, raw, test.id, want)
				}
				calls = append(calls, string(raw[0]))
			}
			if calls[0] != calls[1] {
				t.Errorf("part calls differ: %s vs %s", calls[0], calls[1])
			}
			if strings.Count(log, "part=segment") != 2 {
				t.Errorf("log = %q, want a part=segment line per part", log)
			}

			log = captureStderr(t, func() { _ = test.split(a, t.Context(), false) })
			raw, messages := managedAIDHookRun{bodies: bodies()}.messages(t)
			if len(messages) != 2 || messages[1].Role != "tool" || messages[1].Content.Text != output {
				t.Fatalf("unsplit output = %s, want the tool message with the output once", raw)
			}
			if !strings.Contains(log, "part=whole") {
				t.Errorf("log = %q, want part=whole", log)
			}
		})
	}
}

// aidToolOutputText sends an output once: a string as it is, an object as its
// string leaves, and the compact JSON alone when there is no string leaf or
// the leaf walk stopped at its bounds, so no part of the output is dropped.
func TestAIDToolOutputText(t *testing.T) {
	manyLeaves := make([]interface{}, 300)
	for i := range manyLeaves {
		manyLeaves[i] = "line"
	}
	deep := interface{}("bottom")
	for range 12 {
		deep = map[string]interface{}{"next": deep}
	}
	for _, test := range []struct {
		name   string
		output interface{}
		want   string
	}{
		{"nil", nil, ""},
		{"string", "total 0\n", "total 0\n"},
		{"object", map[string]interface{}{"stdout": "a", "stderr": "b", "interrupted": false}, "b\na"},
		{"nested", map[string]interface{}{"file": map[string]interface{}{"content": "x", "numLines": 1}}, "x"},
		{"no string leaf", map[string]interface{}{"exit_code": 0, "ok": true}, `{"exit_code":0,"ok":true}`},
		{"only blank strings", map[string]interface{}{"stdout": " ", "stderr": ""}, `{"stderr":"","stdout":" "}`},
	} {
		if got := aidToolOutputText(test.output); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
	for name, output := range map[string]interface{}{"too many leaves": manyLeaves, "too deep": deep} {
		encoded, _ := json.Marshal(output)
		if got := aidToolOutputText(output); got != string(encoded) {
			t.Errorf("%s: %.80q, want the compact JSON", name, got)
		}
	}
	// The text path keeps its strings-then-JSON form for the local detectors.
	object := map[string]interface{}{"stdout": "a"}
	if got := structuredHookContentString(object); got != "a\n{\"stdout\":\"a\"}" {
		t.Errorf("structuredHookContentString = %q, want it unchanged", got)
	}
}
