// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// aidRoutedRequest is one request the managed client sent, with its path.
type aidRoutedRequest struct {
	path string
	body []byte
}

// runManagedAIDHookRouted is runManagedAIDHook with the path of each request
// kept, so a test can tell the v1 endpoint from Agent Inspect.
func runManagedAIDHookRouted(
	t *testing.T,
	connectorName string,
	payload map[string]interface{},
) ([]aidRoutedRequest, string) {
	t.Helper()
	installCorrelationHMACForTest(t)
	var mu sync.Mutex
	var seen []aidRoutedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, aidRoutedRequest{path: r.URL.Path, body: body})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == agentInspectURLPath {
			_, _ = io.WriteString(w, allowV2)
			return
		}
		_, _ = io.WriteString(w, allowV1)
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
	run := runManagedAIDHookOn(t, a, func() [][]byte { return nil }, connectorName, payload, nil)
	mu.Lock()
	defer mu.Unlock()
	return append([]aidRoutedRequest(nil), seen...), run.log
}

// With AI Defense 2.0 on and an accepted product, a tool output goes to Agent
// Inspect as its tool_result step, as it did before the v1 tool message: the
// step is built from the context, never from the v1 messages, and the wire
// log names the Agent Inspect route.
func TestHookManagedAIDOnly_ToolResultAgentInspectStep(t *testing.T) {
	useAgentInspect(t, true, "urn:cisco:defenseclaw:v1:cmid:device-1:product:anthropic.claude-code", agentIDResolved)
	payload := postToolUseFromGolden(t, "claudecode", map[string]interface{}{"stdout": "total 0", "interrupted": false})
	payload["tool_use_id"] = "toolu_01AgentInspect"
	seen, log := runManagedAIDHookRouted(t, "claudecode", payload)
	if len(seen) != 1 || seen[0].path != agentInspectURLPath {
		t.Fatalf("requests = %+v, want one to Agent Inspect (log=%q)", seen, log)
	}
	var body struct {
		HookPoint string `json:"hook_point"`
		Step      struct {
			Type string `json:"type"`
			Tool struct {
				Name   string `json:"name"`
				Result string `json:"result"`
			} `json:"tool"`
		} `json:"step"`
		Messages json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(seen[0].body, &body); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, seen[0].body)
	}
	if body.HookPoint != agentHookPostTool || body.Step.Type != agentStepToolResult ||
		body.Step.Tool.Name != "Bash" || !strings.Contains(body.Step.Tool.Result, "total 0") {
		t.Errorf("body = %s, want the Bash tool_result step at post_tool", seen[0].body)
	}
	if body.Messages != nil || bytes.Contains(seen[0].body, []byte(`"role":"tool"`)) {
		t.Errorf("body = %s, want no v1 messages", seen[0].body)
	}
	if !strings.Contains(log, "wire=agent-inspect hook_point="+agentHookPostTool+" step="+agentStepToolResult) {
		t.Errorf("log = %q, want the Agent Inspect tool_result line", log)
	}
}

// With AI Defense 2.0 on but a product Agent Inspect does not accept, the
// tool output keeps the v1 endpoint and goes as the tool message answering its
// call, as with AI Defense 2.0 off.
func TestHookManagedAIDOnly_ToolResultV1WhenProductNotAccepted(t *testing.T) {
	useAgentInspect(t, true, "urn:cisco:defenseclaw:v1:cmid:device-1:product:github.copilot", agentIDResolved)
	payload := postToolUseFromGolden(t, "claudecode", "total 0")
	payload["tool_use_id"] = "toolu_01V1Route"
	seen, log := runManagedAIDHookRouted(t, "claudecode", payload)
	if len(seen) != 1 || seen[0].path != "/api/v1/inspect/defense_claw" {
		t.Fatalf("requests = %+v, want one to the v1 endpoint (log=%q)", seen, log)
	}
	run := managedAIDHookRun{bodies: [][]byte{seen[0].body}, log: log}
	raw, messages := run.messages(t)
	if len(messages) != 2 || messages[1].Role != "tool" || messages[1].ToolCallID != "toolu_01V1Route" ||
		messages[1].Content.Text != "total 0" {
		t.Fatalf("messages = %s, want the tool call then the tool message answering it", raw)
	}
	if !strings.Contains(log, "[aid] Tool output sent as a tool message: connector=claudecode") ||
		!strings.Contains(log, "messages=[assistant:tool_calls, tool:text]") {
		t.Errorf("log = %q, want the v1 tool-message line", log)
	}
}

// With the AID lane off (OSS, or no AI Defense configured) no adapter builds
// the call a tool output answers, so the hook path never builds the output's
// AID text either.
func TestToolResultAIDCallNilWithAIDOff(t *testing.T) {
	a := &APIServer{}
	ctx := t.Context()
	if call := a.claudeCodeAIDToolResultCall(ctx, claudeCodeHookRequest{
		HookEventName: "PostToolUse", ToolName: "Bash", ToolResponse: "x",
	}); call != nil {
		t.Errorf("claudecode call = %+v, want nil with AID off", call)
	}
	if call := a.codexAIDToolResultCall(ctx, codexHookRequest{
		HookEventName: "PostToolUse", ToolName: "shell", ToolResponse: "x",
	}); call != nil {
		t.Errorf("codex call = %+v, want nil with AID off", call)
	}
}
