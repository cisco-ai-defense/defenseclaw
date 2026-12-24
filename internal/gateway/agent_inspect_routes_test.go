// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// The tests below drive each managed entry point with the Agent Inspect route
// on and check the step the endpoint receives.

func onlyV2Request(t *testing.T, s *agentInspectServer) agentInspectRequestSeen {
	t.Helper()
	seen := s.seen()
	if len(seen) != 1 || seen[0].path != "/api/v2/defenseclaw/inspect/agent" {
		t.Fatalf("requests = %+v, want one Agent Inspect request", seen)
	}
	if seen[0].agentID != testSurfaceID || seen[0].profile != clientProfileDefenseClaw {
		t.Fatalf("routing headers = %q / %q", seen[0].agentID, seen[0].profile)
	}
	return seen[0]
}

func stepOf(t *testing.T, got agentInspectRequestSeen, hookPoint, stepType string) map[string]interface{} {
	t.Helper()
	if got.body["hook_point"] != hookPoint {
		t.Fatalf("hook_point = %v, want %s (body=%v)", got.body["hook_point"], hookPoint, got.body)
	}
	step, _ := got.body["step"].(map[string]interface{})
	if step["type"] != stepType {
		t.Fatalf("step.type = %v, want %s (body=%v)", step["type"], stepType, got.body)
	}
	return step
}

func toolOf(step map[string]interface{}) map[string]interface{} {
	tool, _ := step["tool"].(map[string]interface{})
	return tool
}

func postClaudeCodePreToolUse(t *testing.T, a *APIServer) {
	t.Helper()
	installCorrelationHMACForTest(t)
	a.scannerCfg.Guardrail.Connector = "claudecode"
	a.scannerCfg.Guardrail.Mode = "action"
	payload := loadGoldenHookPayload(t, "claudecode", "pre_tool_block")
	payload["tool_use_id"] = "toolu_01U3wpX"
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	a.handleAgentHook("claudecode").ServeHTTP(response,
		httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", bytes.NewReader(raw)))
	if response.Code != http.StatusOK {
		t.Fatalf("hook status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAgentInspectRoutes_HookPreToolUse(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v2Body: allowV2}
	a := managedHookServer(newAgentInspectTestClient(t, s))

	log := captureStderr(t, func() { postClaudeCodePreToolUse(t, a) })

	tool := toolOf(stepOf(t, onlyV2Request(t, s), agentHookPreTool, agentStepToolCall))
	if tool["name"] != "Bash" || tool["call_id"] != "toolu_01U3wpX" {
		t.Errorf("tool = %v, want Bash with the agent's call id", tool)
	}
	if _, ok := tool["arguments"].(map[string]interface{}); !ok {
		t.Errorf("arguments = %v, want the JSON object", tool["arguments"])
	}
	if !strings.Contains(log, "wire=agent-inspect hook_point=pre_tool step=tool_call") {
		t.Errorf("log = %q, want the Agent Inspect wire", log)
	}
}

func TestAgentInspectRoutes_HookPreToolUseUnresolvedStaysV1(t *testing.T) {
	useAgentInspect(t, true, "", "unresolved")
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	a := managedHookServer(newAgentInspectTestClient(t, s))

	log := captureStderr(t, func() { postClaudeCodePreToolUse(t, a) })

	seen := s.seen()
	if len(seen) != 1 || seen[0].path != "/api/v1/inspect/defense_claw" {
		t.Fatalf("requests = %+v, want one v1 request", seen)
	}
	if messages, _ := seen[0].body["messages"].([]interface{}); len(messages) != 2 {
		t.Errorf("v1 messages = %v, want the tool call and the text form", seen[0].body["messages"])
	}
	if !strings.Contains(log, "messages=[assistant:tool_calls, user:text]") {
		t.Errorf("log = %q, want the v1 wire", log)
	}
}

func TestAgentInspectRoutes_TextOnlyToolCallKeepsToolStep(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v2Body: allowV2}
	a := managedHookServer(newAgentInspectTestClient(t, s))

	log := captureStderr(t, func() {
		_ = a.inspectToolPolicy(&ToolInspectRequest{
			Tool: "Bash", Args: json.RawMessage(`{"command":"ls"}`), Direction: "tool_call", Connector: "claudecode",
		})
	})

	tool := toolOf(stepOf(t, onlyV2Request(t, s), agentHookPreTool, agentStepToolCall))
	if tool["name"] != "Bash" {
		t.Errorf("tool = %v, want Bash", tool)
	}
	const want = `[aid] PreToolUse sent to Agent Inspect as a tool call: connector=claudecode event=<unknown> tool="Bash" v1_text_reason=contract_undeclared`
	if !strings.Contains(log, want) || strings.Contains(log, "sent as text only") {
		t.Errorf("log = %q, want %q", log, want)
	}
}

// A tool call that names no tool goes to v1 as text, and the wire log says so.
func TestAgentInspectRoutes_ToolCallWithoutToolGoesToV1(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	a := managedHookServer(newAgentInspectTestClient(t, s))

	log := captureStderr(t, func() {
		_ = a.inspectToolPolicy(&ToolInspectRequest{
			Tool: " ", Args: json.RawMessage(`{"command":"ls"}`), Direction: "tool_call", Connector: "claudecode",
		})
	})

	if seen := s.seen(); len(seen) != 1 || seen[0].path != "/api/v1/inspect/defense_claw" {
		t.Fatalf("requests = %+v, want one v1 request", seen)
	}
	const want = `[aid] PreToolUse sent as text only: connector=claudecode event=<unknown> tool=<none> reason=contract_undeclared`
	if !strings.Contains(log, want) || strings.Contains(log, "Agent Inspect cannot receive it") {
		t.Errorf("log = %q, want %q", log, want)
	}
}

func TestAgentInspectRoutes_InspectEndpoints(t *testing.T) {
	cases := []struct {
		name      string
		post      func(*testing.T, *APIServer, string) (*httptest.ResponseRecorder, ToolInspectVerdict)
		body      string
		hookPoint string
		stepType  string
		check     func(t *testing.T, step map[string]interface{})
	}{
		{
			name: "request", post: postInspectRequest, body: `{"content":"summarize this"}`,
			hookPoint: agentHookPreModel, stepType: agentStepModelInput,
			check: func(t *testing.T, step map[string]interface{}) {
				if turn, _ := step["messages"].([]interface{}); len(turn) != 1 {
					t.Errorf("turn = %v, want the prompt", step["messages"])
				}
			},
		},
		{
			name: "response", post: postInspectResponse, body: `{"content":"model answer"}`,
			hookPoint: agentHookPostModel, stepType: agentStepModelOutput,
			check: func(t *testing.T, step map[string]interface{}) {
				msg, _ := step["message"].(map[string]interface{})
				content, _ := msg["content"].(map[string]interface{})
				if msg["role"] != "assistant" || content["text"] != "model answer" {
					t.Errorf("message = %v, want the assistant answer", msg)
				}
			},
		},
		{
			name: "tool response", post: postInspectToolResponse, body: `{"tool":"read_file","output":"ordinary result"}`,
			hookPoint: agentHookPostTool, stepType: agentStepToolResult,
			check: func(t *testing.T, step map[string]interface{}) {
				tool := toolOf(step)
				if tool["name"] != "read_file" || tool["result"] != "ordinary result" {
					t.Errorf("tool = %v, want read_file with the raw output", tool)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			api := testAPIServerWithConfig(t, "action")
			api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
			api.SetCiscoInspector(newAgentInspectTestClient(t, s))

			response, verdict := tc.post(t, api, tc.body)
			if response.Code != http.StatusOK || verdict.Action != "allow" {
				t.Fatalf("status=%d verdict=%+v, want 200/allow", response.Code, verdict)
			}
			tc.check(t, stepOf(t, onlyV2Request(t, s), tc.hookPoint, tc.stepType))
		})
	}
}

func TestAgentInspectRoutes_ProxyLane(t *testing.T) {
	t.Run("prompt", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v2Body: allowV2}
		g := NewGuardrailInspector("both", nil, nil)
		g.SetManagedMode(true)
		g.SetCiscoInspector(newAgentInspectTestClient(t, s))

		g.Inspect(t.Context(), "prompt", "second", []ChatMessage{
			{Role: "user", Content: "first"},
			{Role: "assistant", Content: "reply"},
			{Role: "user", Content: "second"},
		}, "gpt", "action")

		got := onlyV2Request(t, s)
		step := stepOf(t, got, agentHookPreModel, agentStepModelInput)
		turn, _ := step["messages"].([]interface{})
		history, _ := got.body["history"].([]interface{})
		if len(turn) != 1 || len(history) != 2 {
			t.Errorf("turn=%d history=%d, want 1 and 2", len(turn), len(history))
		}
	})
	t.Run("completion", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v2Body: allowV2}
		g := NewGuardrailInspector("both", nil, nil)
		g.SetManagedMode(true)
		g.SetCiscoInspector(newAgentInspectTestClient(t, s))

		g.Inspect(t.Context(), "completion", "provider response",
			[]ChatMessage{{Role: "user", Content: "prior prompt"}}, "gpt", "action")

		step := stepOf(t, onlyV2Request(t, s), agentHookPostModel, agentStepModelOutput)
		msg, _ := step["message"].(map[string]interface{})
		if msg["role"] != "assistant" {
			t.Errorf("message = %v, want the assistant response", msg)
		}
	})
}
