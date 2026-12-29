// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
)

const testSurfaceID = "urn:cisco:defenseclaw:v1:cmid:device-1:product:openai.codex"

// agentInspectServer records every request and answers each path with its
// configured status and body.
type agentInspectServer struct {
	mu       sync.Mutex
	requests []agentInspectRequestSeen
	v1Body   string
	v2Status int
	v2Body   string
}

type agentInspectRequestSeen struct {
	path       string
	auth       string
	agentID    string
	profile    string
	resolution string
	body       map[string]interface{}
}

func (s *agentInspectServer) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]interface{}
	_ = json.Unmarshal(raw, &body)
	s.mu.Lock()
	s.requests = append(s.requests, agentInspectRequestSeen{
		path:       r.URL.Path,
		auth:       r.Header.Get("Authorization"),
		agentID:    r.Header.Get(agentIDHeader),
		profile:    r.Header.Get(clientProfileHeader),
		resolution: r.Header.Get("X-Cisco-DefenseClaw-Agent-Id-Resolution"),
		body:       body,
	})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == agentInspectURLPath {
		if s.v2Status != 0 && s.v2Status != http.StatusOK {
			w.WriteHeader(s.v2Status)
		}
		_, _ = io.WriteString(w, s.v2Body)
		return
	}
	_, _ = io.WriteString(w, s.v1Body)
}

func (s *agentInspectServer) seen() []agentInspectRequestSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agentInspectRequestSeen(nil), s.requests...)
}

func newAgentInspectTestClient(t *testing.T, s *agentInspectServer, tokens ...string) *CiscoDefenseClawInspectClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)
	if len(tokens) == 0 {
		tokens = []string{"cmid-token-1"}
	}
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{Endpoint: srv.URL, TimeoutMs: 3000}, newFakeCloudProvider(tokens...))
	if c == nil {
		t.Fatal("expected non-nil client")
	}
	return c
}

// useAgentInspect turns the route on with the given identity for one test.
func useAgentInspect(t *testing.T, on bool, id, resolution string) {
	t.Helper()
	prevActive := agentInspectRouteActive
	prevIdentity := agentInspectIdentity
	agentInspectRouteActive = func() bool { return on }
	agentInspectIdentity = func(context.Context) (string, string, bool) {
		return id, resolution, id != "" || resolution != ""
	}
	t.Cleanup(func() {
		agentInspectRouteActive = prevActive
		agentInspectIdentity = prevIdentity
	})
}

// Off the AI Defense 2.0 gate, no install routes to Agent Inspect.
func TestAgentInspect_OffWithoutAIDefense2Gate(t *testing.T) {
	if agentInspectRouteActive() {
		t.Fatal("route must be off without the AI Defense 2.0 gate")
	}
	if _, _, ok := agentInspectIdentity(context.Background()); ok {
		t.Fatal("no request may have an identity without the AI Defense 2.0 gate")
	}
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	c := newAgentInspectTestClient(t, s)
	ctx := withAgentInspectStep(t.Context(), agentToolCallStep("Bash", "", json.RawMessage(`{}`), false))
	c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "x"}})
	seen := s.seen()
	if len(seen) != 1 || seen[0].path != "/api/v1/inspect/defense_claw" {
		t.Fatalf("requests = %+v, want one v1 request", seen)
	}
}

// On the AI Defense 2.0 gate, a request whose product surface resolved goes to
// Agent Inspect with that surface ID; any other resolution stays on v1.
func TestAgentInspect_FollowsAIDefense2GateAndResolution(t *testing.T) {
	prev := avcAgentOn.Load()
	avcAgentOn.Store(true)
	t.Cleanup(func() { avcAgentOn.Store(prev) })

	cases := []struct {
		name     string
		result   avcagentid.Result
		wantPath string
	}{
		{"resolved", avcagentid.Result{Resolution: avcagentid.Resolved, ID: testSurfaceID}, agentInspectURLPath},
		{"ambiguous", avcagentid.Result{Resolution: avcagentid.Ambiguous}, "/api/v1/inspect/defense_claw"},
		{"unresolved", avcagentid.Result{Resolution: avcagentid.Unresolved}, "/api/v1/inspect/defense_claw"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx := context.WithValue(t.Context(), avcAgentContextKey{}, tc.result)
			c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "hello"}})
			seen := s.seen()
			if len(seen) != 1 || seen[0].path != tc.wantPath {
				t.Fatalf("requests = %+v, want one to %s", seen, tc.wantPath)
			}
			if tc.wantPath == agentInspectURLPath && seen[0].agentID != testSurfaceID {
				t.Errorf("agent id header = %q, want %q", seen[0].agentID, testSurfaceID)
			}
		})
	}
}

const allowV2 = `{"is_safe":true,"action":"Allow","policy":{"access":"allow","profiles_run":["p1"]}}`
const allowV1 = `{"is_safe":true,"action":"Allow"}`

func TestAgentInspect_RoutesOnlyResolvedIdentityWhenOn(t *testing.T) {
	cases := []struct {
		name       string
		on         bool
		id         string
		resolution string
		wantPath   string
	}{
		{"route off", false, testSurfaceID, agentIDResolved, "/api/v1/inspect/defense_claw"},
		{"no identity", true, "", "", "/api/v1/inspect/defense_claw"},
		{"unresolved", true, "", "unresolved", "/api/v1/inspect/defense_claw"},
		{"ambiguous", true, "", "ambiguous", "/api/v1/inspect/defense_claw"},
		{"resolved", true, testSurfaceID, agentIDResolved, agentInspectURLPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, tc.on, tc.id, tc.resolution)
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hello"}}); v == nil || v.Action != "allow" {
				t.Fatalf("verdict = %+v, want allow", v)
			}
			seen := s.seen()
			if len(seen) != 1 || seen[0].path != tc.wantPath {
				t.Fatalf("requests = %+v, want one to %s", seen, tc.wantPath)
			}
		})
	}
}

func TestAgentInspect_WireShapeAndHeaders(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v2Body: allowV2}
	c := newAgentInspectTestClient(t, s)

	c.Inspect(t.Context(), []ChatMessage{
		{Role: "system", Content: "be helpful"},
		{Role: "user", Content: "first"},
		{Role: "assistant", Content: "answer"},
		{Role: "user", Content: "second"},
	})
	seen := s.seen()
	if len(seen) != 1 {
		t.Fatalf("requests = %d, want 1", len(seen))
	}
	got := seen[0]
	if got.auth != "Bearer cmid-token-1" {
		t.Errorf("Authorization = %q", got.auth)
	}
	if got.agentID != testSurfaceID {
		t.Errorf("agent id header = %q", got.agentID)
	}
	if got.profile != clientProfileDefenseClaw {
		t.Errorf("client profile header = %q, want %q", got.profile, clientProfileDefenseClaw)
	}
	if got.resolution != "" {
		t.Errorf("resolution header = %q, want none", got.resolution)
	}
	if got.body["hook_point"] != agentHookPreModel {
		t.Errorf("hook_point = %v, want pre_model", got.body["hook_point"])
	}
	step, _ := got.body["step"].(map[string]interface{})
	if step["type"] != agentStepModelInput {
		t.Errorf("step.type = %v, want model_input", step["type"])
	}
	turn, _ := step["messages"].([]interface{})
	history, _ := got.body["history"].([]interface{})
	if len(turn) != 1 || len(history) != 3 {
		t.Fatalf("turn=%d history=%d, want 1 and 3", len(turn), len(history))
	}
	msg, _ := turn[0].(map[string]interface{})
	content, _ := msg["content"].(map[string]interface{})
	if msg["role"] != "user" || content["text"] != "second" {
		t.Errorf("turn message = %v", msg)
	}
	for _, key := range []string{"messages", "agent_class", "metadata", "dc_metadata"} {
		if _, ok := got.body[key]; ok {
			t.Errorf("v2 body must not carry v1 field %q", key)
		}
	}
}

func TestAgentInspect_StepTypes(t *testing.T) {
	cases := []struct {
		name     string
		step     *agentInspectStep
		messages []ChatMessage
		hook     string
		check    func(t *testing.T, step map[string]interface{})
	}{
		{
			name:     "tool call with object arguments",
			step:     ptrStep(agentToolCallStep("Bash", "call-1", json.RawMessage(`{"command":"ls"}`), false)),
			messages: []ChatMessage{{Role: "user", Content: "Tool call: Bash\n{}"}},
			hook:     agentHookPreTool,
			check: func(t *testing.T, step map[string]interface{}) {
				tool, _ := step["tool"].(map[string]interface{})
				args, _ := tool["arguments"].(map[string]interface{})
				if step["type"] != agentStepToolCall || tool["name"] != "Bash" || tool["call_id"] != "call-1" || args["command"] != "ls" {
					t.Errorf("step = %v", step)
				}
			},
		},
		{
			name:     "tool call with non-object arguments",
			step:     ptrStep(agentToolCallStep("shell", "", json.RawMessage(`rm -rf /tmp/x`), false)),
			messages: []ChatMessage{{Role: "user", Content: "Tool call: shell\nrm"}},
			hook:     agentHookPreTool,
			check: func(t *testing.T, step map[string]interface{}) {
				tool, _ := step["tool"].(map[string]interface{})
				if tool["arguments"] != "rm -rf /tmp/x" {
					t.Errorf("arguments = %v, want the string form", tool["arguments"])
				}
			},
		},
		{
			name:     "tool result",
			step:     ptrStep(agentToolResultStep(context.Background(), "Read", "call-2", "file body")),
			messages: []ChatMessage{{Role: "user", Content: "Tool call: Read\nfile body"}},
			hook:     agentHookPostTool,
			check: func(t *testing.T, step map[string]interface{}) {
				tool, _ := step["tool"].(map[string]interface{})
				if step["type"] != agentStepToolResult || tool["name"] != "Read" || tool["result"] != "file body" {
					t.Errorf("step = %v", step)
				}
			},
		},
		{
			name:     "hook response text",
			step:     &agentInspectStep{hookPoint: agentHookPostModel, stepType: agentStepModelOutput},
			messages: []ChatMessage{{Role: "user", Content: "model said this"}},
			hook:     agentHookPostModel,
			check: func(t *testing.T, step map[string]interface{}) {
				msg, _ := step["message"].(map[string]interface{})
				if step["type"] != agentStepModelOutput || msg["role"] != "assistant" {
					t.Errorf("step = %v", step)
				}
			},
		},
		{
			name:     "no hint, list ends with assistant",
			messages: []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}},
			hook:     agentHookPostModel,
			check: func(t *testing.T, step map[string]interface{}) {
				if step["type"] != agentStepModelOutput {
					t.Errorf("step = %v", step)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx := t.Context()
			if tc.step != nil {
				ctx = withAgentInspectStep(ctx, *tc.step)
			}
			c.Inspect(ctx, tc.messages)
			seen := s.seen()
			if len(seen) != 1 || seen[0].path != agentInspectURLPath {
				t.Fatalf("requests = %+v, want one v2 request", seen)
			}
			if seen[0].body["hook_point"] != tc.hook {
				t.Errorf("hook_point = %v, want %s", seen[0].body["hook_point"], tc.hook)
			}
			step, _ := seen[0].body["step"].(map[string]interface{})
			tc.check(t, step)
		})
	}
}

func ptrStep(step agentInspectStep) *agentInspectStep { return &step }

// Agent Inspect requires every model_input message to have content: a blank
// one is left out of the turn and of the history, and a blank turn with no
// system note and no model answer before it is not sent.
func TestAgentInspect_BlankMessagesInCurrentTurn(t *testing.T) {
	prompt, _ := agentModelStep("prompt")
	t.Run("blank message beside content", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v2Body: allowV2}
		c := newAgentInspectTestClient(t, s)
		messages := []ChatMessage{
			{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"},
			{Role: "tool", Content: "out"}, {Role: "user", Content: " "},
		}
		if v := c.Inspect(withAgentInspectStep(t.Context(), prompt), messages); v == nil {
			t.Fatal("missing verdict")
		}
		seen := s.seen()
		if len(seen) != 1 {
			t.Fatalf("requests = %d, want 1", len(seen))
		}
		step, _ := seen[0].body["step"].(map[string]interface{})
		turn, _ := step["messages"].([]interface{})
		if step["type"] != agentStepModelInput || len(turn) != 1 {
			t.Fatalf("step = %v, want a model_input of the tool message alone", step)
		}
		msg, _ := turn[0].(map[string]interface{})
		content, _ := msg["content"].(map[string]interface{})
		if msg["role"] != "tool" || content["text"] != "out" {
			t.Errorf("turn = %v, want tool:out", turn)
		}
	})
	for _, tc := range []struct {
		name     string
		messages []ChatMessage
	}{
		{"blank turn alone", []ChatMessage{{Role: "user", Content: "  "}}},
		{"blank turn with a blank system note", []ChatMessage{{Role: "system", Content: " "}, {Role: "user", Content: "  "}}},
		{"blank turn after a blank answer", []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant", Content: ""}, {Role: "user", Content: " "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx, skip := withAgentInspectSkip(withAgentInspectStep(t.Context(), prompt))
			if v := c.Inspect(ctx, tc.messages); v != nil {
				t.Errorf("verdict = %+v, want none", v)
			}
			if !skip.skipped.Load() {
				t.Error("the step was not recorded as not sent")
			}
			if got := len(s.seen()); got != 0 {
				t.Errorf("requests = %d, want 0", got)
			}
		})
	}
}

// Blank messages are left out of the history as well as the turn: Agent
// Inspect rejects a request with any message that has no content, and a
// multi-turn conversation carries empty assistant and tool messages.
func TestAgentInspect_BlankMessagesInHistory(t *testing.T) {
	const calls = `[{"id":"call_1","type":"function","function":{"name":"Bash","arguments":"{}"}}]`
	prompt, _ := agentModelStep("prompt")
	response, _ := agentModelStep("response")
	cases := []struct {
		name        string
		step        agentInspectStep
		messages    []ChatMessage
		wantType    string
		wantHistory []string
	}{
		{
			name: "model_input",
			step: prompt,
			messages: []ChatMessage{
				{Role: "system", Content: ""}, {Role: "user", Content: "q"}, {Role: "assistant", Content: "  "},
				{Role: "tool", Content: ""}, {Role: "assistant", ToolCalls: json.RawMessage(calls)},
				{Role: "tool", Content: "\n"}, {Role: "assistant", Content: "a"}, {Role: "user", Content: "next"},
			},
			wantType:    agentStepModelInput,
			wantHistory: []string{"user:q", "assistant:", "assistant:a"},
		},
		{
			name: "model_output",
			step: response,
			messages: []ChatMessage{
				{Role: "user", Content: "q"}, {Role: "assistant", Content: ""}, {Role: "tool", Content: " "},
				{Role: "user", Content: "q2"}, {Role: "assistant", Content: "a2"},
			},
			wantType:    agentStepModelOutput,
			wantHistory: []string{"user:q", "user:q2"},
		},
		{
			name:        "only blank history",
			step:        prompt,
			messages:    []ChatMessage{{Role: "assistant", Content: " "}, {Role: "user", Content: "q"}},
			wantType:    agentStepModelInput,
			wantHistory: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(withAgentInspectStep(t.Context(), tc.step), tc.messages); v == nil || v.Action != "allow" {
				t.Fatalf("verdict = %+v, want allow", v)
			}
			got := onlyV2Request(t, s)
			if step, _ := got.body["step"].(map[string]interface{}); step["type"] != tc.wantType {
				t.Fatalf("step = %v, want %s", step, tc.wantType)
			}
			raw, present := got.body["history"]
			if len(tc.wantHistory) == 0 {
				if present {
					t.Fatalf("history = %v, want none", raw)
				}
				return
			}
			history, _ := raw.([]interface{})
			var roles []string
			for _, h := range history {
				m, _ := h.(map[string]interface{})
				content, _ := m["content"].(map[string]interface{})
				text, _ := content["text"].(string)
				if strings.TrimSpace(text) == "" && m["tool_calls"] == nil {
					t.Errorf("history message %v has no content", m)
				}
				roles = append(roles, fmt.Sprintf("%v:%s", m["role"], text))
			}
			if strings.Join(roles, ",") != strings.Join(tc.wantHistory, ",") {
				t.Errorf("history = %v, want %v", roles, tc.wantHistory)
			}
		})
	}
}

// A prompt with no input after the model's last answer is sent as that
// answer's model_output, the split v1 inspection makes, because Agent Inspect
// rejects it as a model_input.
func TestAgentInspect_PromptEndingInModelOutput(t *testing.T) {
	prompt, _ := agentModelStep("prompt")
	cases := []struct {
		name        string
		step        *agentInspectStep
		messages    []ChatMessage
		wantMessage string
		wantHistory []string
	}{
		{
			name:        "prompt ending in an assistant message",
			step:        &prompt,
			messages:    []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}},
			wantMessage: "a",
			wantHistory: []string{"user:q"},
		},
		{
			name: "prompt with a system note after the assistant message",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}, {Role: "system", Content: "note"},
			},
			wantMessage: "note",
			wantHistory: []string{"user:q", "assistant:a"},
		},
		{
			name:        "no hint, only system messages",
			messages:    []ChatMessage{{Role: "system", Content: "s1"}, {Role: "system", Content: "s2"}},
			wantMessage: "s2",
			wantHistory: []string{"system:s1"},
		},
		{
			name:        "history followed by a blank current turn",
			step:        &prompt,
			messages:    []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}, {Role: "user", Content: "  "}},
			wantMessage: "a",
			wantHistory: []string{"user:q"},
		},
		{
			// The note is not dropped: the step is what the list ending in it
			// sends, as in "prompt with a system note after the assistant
			// message". The blank tool message is left out of the history.
			name: "blank current turn with a system note",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"},
				{Role: "tool", Content: ""}, {Role: "system", Content: "note"}, {Role: "user", Content: "\n"},
			},
			wantMessage: "note",
			wantHistory: []string{"user:q", "assistant:a"},
		},
		{
			name: "blank current turn with two system notes",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"}, {Role: "system", Content: "n1"},
				{Role: "tool", Content: " "}, {Role: "system", Content: "n2"}, {Role: "user", Content: ""}, {Role: "system", Content: " "},
			},
			wantMessage: "n2",
			wantHistory: []string{"user:q", "assistant:a", "system:n1"},
		},
		{
			name:        "blank turn after a system prompt",
			step:        &prompt,
			messages:    []ChatMessage{{Role: "system", Content: "s"}, {Role: "user", Content: "  "}},
			wantMessage: "s",
		},
		{
			name: "blank turn after a blank answer keeps the earlier answer",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q1"}, {Role: "assistant", Content: "a1"}, {Role: "user", Content: "q2"},
				{Role: "assistant", Content: ""}, {Role: "user", Content: " "},
			},
			wantMessage: "a1",
			wantHistory: []string{"user:q1"},
		},
		{
			name: "prompt ending in blank trailing system note keeps earlier note",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q"}, {Role: "assistant", Content: "a"},
				{Role: "system", Content: "note"}, {Role: "system", Content: " "},
			},
			wantMessage: "note",
			wantHistory: []string{"user:q", "assistant:a"},
		},
		{
			name: "prompt ending in blank trailing assistant message keeps earlier answer",
			step: &prompt,
			messages: []ChatMessage{
				{Role: "user", Content: "q1"}, {Role: "assistant", Content: "a1"},
				{Role: "user", Content: "q2"}, {Role: "assistant", Content: ""},
			},
			wantMessage: "a1",
			wantHistory: []string{"user:q1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx := t.Context()
			if tc.step != nil {
				ctx = withAgentInspectStep(ctx, *tc.step)
			}
			if v := c.Inspect(ctx, tc.messages); v == nil || v.Action != "allow" {
				t.Fatalf("verdict = %+v, want allow", v)
			}
			seen := s.seen()
			if len(seen) != 1 || seen[0].path != agentInspectURLPath {
				t.Fatalf("requests = %+v, want one v2 request", seen)
			}
			body := seen[0].body
			if body["hook_point"] != agentHookPostModel {
				t.Errorf("hook_point = %v, want post_model", body["hook_point"])
			}
			step, _ := body["step"].(map[string]interface{})
			msg, _ := step["message"].(map[string]interface{})
			content, _ := msg["content"].(map[string]interface{})
			if step["type"] != agentStepModelOutput || msg["role"] != "assistant" || content["text"] != tc.wantMessage {
				t.Errorf("step = %v, want model_output of %q", step, tc.wantMessage)
			}
			history, _ := body["history"].([]interface{})
			var got []string
			for _, h := range history {
				m, _ := h.(map[string]interface{})
				c, _ := m["content"].(map[string]interface{})
				got = append(got, fmt.Sprintf("%v:%v", m["role"], c["text"]))
			}
			if strings.Join(got, ",") != strings.Join(tc.wantHistory, ",") {
				t.Errorf("history = %v, want %v", got, tc.wantHistory)
			}
		})
	}
}

// A model step with nothing Agent Inspect accepts is not sent anywhere and
// yields no verdict, as v1 does when AI Defense rejects the request. The
// tenant's generation, not the step, picks the endpoint.
func TestAgentInspect_NotSendableModelStepIsNotSent(t *testing.T) {
	prompt, _ := agentModelStep("prompt")
	response, _ := agentModelStep("response")
	cases := []struct {
		name     string
		step     agentInspectStep
		messages []ChatMessage
	}{
		{"prompt with no messages", prompt, nil},
		{"response with no messages", response, nil},
		{"response with blank text", response, []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant", Content: "  "}}},
		{"prompt ending in a blank assistant message", prompt, []ChatMessage{{Role: "user", Content: "q"}, {Role: "assistant"}}},
		{"response with blank text and empty tool calls", response, []ChatMessage{{Role: "assistant", ToolCalls: json.RawMessage(`[]`)}}},
		{"response with blank text and null tool calls", response, []ChatMessage{{Role: "assistant", ToolCalls: json.RawMessage(`null`)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(withAgentInspectStep(t.Context(), tc.step), tc.messages); v != nil {
				t.Fatalf("verdict = %+v, want none", v)
			}
			if seen := s.seen(); len(seen) != 0 {
				t.Fatalf("requests = %+v, want none", seen)
			}
		})
	}
}

// Messages carry their tool calls as the v1 body does, and an assistant
// message that only calls tools is a model_output Agent Inspect takes.
func TestAgentInspect_MessagesCarryToolCalls(t *testing.T) {
	const calls = `[{"id":"call_1","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"ls\"}"}}]`
	toolCalls := func(t *testing.T, msg interface{}) {
		t.Helper()
		m, _ := msg.(map[string]interface{})
		var want interface{}
		if err := json.Unmarshal([]byte(calls), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(m["tool_calls"], want) {
			t.Errorf("tool_calls = %v, want %s (message=%v)", m["tool_calls"], calls, m)
		}
		if _, ok := m["tool_call_id"]; ok {
			t.Errorf("message = %v, want no tool_call_id, as v1 sends none", m)
		}
	}

	t.Run("history", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v2Body: allowV2}
		c := newAgentInspectTestClient(t, s)
		c.Inspect(t.Context(), []ChatMessage{
			{Role: "user", Content: "list files"},
			{Role: "assistant", ToolCalls: json.RawMessage(calls)},
			{Role: "tool", Content: "a.txt", ToolCallID: "call_1"},
		})
		got := onlyV2Request(t, s)
		history, _ := got.body["history"].([]interface{})
		if len(history) != 2 {
			t.Fatalf("history = %v, want the user and assistant messages", history)
		}
		toolCalls(t, history[1])
		if user, _ := history[0].(map[string]interface{}); user["tool_calls"] != nil {
			t.Errorf("user message = %v, want no tool_calls", user)
		}
		turn, _ := stepOf(t, got, agentHookPreModel, agentStepModelInput)["messages"].([]interface{})
		if len(turn) != 1 {
			t.Fatalf("turn = %v, want the tool message", turn)
		}
		if tool, _ := turn[0].(map[string]interface{}); tool["role"] != "tool" {
			t.Errorf("turn message = %v, want the tool message", tool)
		}
	})

	t.Run("model output with only tool calls", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v2Body: allowV2}
		c := newAgentInspectTestClient(t, s)
		response, _ := agentModelStep("response")
		ctx, skip := withAgentInspectSkip(withAgentInspectStep(t.Context(), response))
		if v := c.Inspect(ctx, []ChatMessage{
			{Role: "user", Content: "list files"},
			{Role: "assistant", Content: " ", ToolCalls: json.RawMessage(calls)},
		}); v == nil || v.Action != "allow" {
			t.Fatalf("verdict = %+v, want allow", v)
		}
		if skip.skipped.Load() {
			t.Error("step recorded as not sent")
		}
		step := stepOf(t, onlyV2Request(t, s), agentHookPostModel, agentStepModelOutput)
		msg, _ := step["message"].(map[string]interface{})
		if msg["role"] != "assistant" {
			t.Errorf("message = %v, want the assistant message", msg)
		}
		toolCalls(t, msg)
	})

	t.Run("body limit covers tool calls", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
		c := newAgentInspectTestClient(t, s)
		big := `[{"id":"call_1","type":"function","function":{"name":"Write","arguments":"` +
			strings.Repeat("<", aidToolCallMaxBytes) + `"}}]`
		ctx, skip := withAgentInspectSkip(t.Context())
		if v := c.Inspect(ctx, []ChatMessage{
			{Role: "user", Content: "write"},
			{Role: "assistant", ToolCalls: json.RawMessage(big)},
		}); v != nil {
			t.Fatalf("verdict = %+v, want none", v)
		}
		if skip.skipped.Load() {
			t.Error("step recorded as not sent; want it reported as a failed call")
		}
		if seen := s.seen(); len(seen) != 0 {
			t.Fatalf("requests = %d, want none", len(seen))
		}
	})
}

// A tool step that names no tool cannot be typed for Agent Inspect, so the v1
// endpoint inspects its text, as it did before Agent Inspect: it is neither
// dropped nor recorded as a benign skip.
func TestAgentInspect_ToolStepWithoutToolGoesToV1(t *testing.T) {
	cases := []struct {
		name string
		step agentInspectStep
	}{
		{"blank tool name", agentToolCallStep("  ", "", json.RawMessage(`{}`), false)},
		{"placeholder tool name", agentToolCallStep("message", "", json.RawMessage(`{}`), false)},
		{"placeholder tool name upper case", agentToolCallStep("MESSAGE", "", json.RawMessage(`{}`), false)},
		{"placeholder tool name padded", agentToolCallStep(" Message ", "", json.RawMessage(`{}`), false)},
		{"label tool name", agentToolCallStep("Bash", "", json.RawMessage(`{}`), true)},
		{"tool result without a tool", agentToolResultStep(context.Background(), "message", "", "out")},
		{"tool result placeholder upper case", agentToolResultStep(context.Background(), "MESSAGE", "", "out")},
		{"tool result without a result", agentToolResultStep(context.Background(), "", "", "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx, skip := withAgentInspectSkip(withAgentInspectStep(t.Context(), tc.step))
			if v := c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "x"}}); v == nil || v.Action != "allow" {
				t.Fatalf("verdict = %+v, want the v1 allow", v)
			}
			if skip.skipped.Load() {
				t.Error("step recorded as not sent; want it inspected by v1")
			}
			if seen := s.seen(); len(seen) != 1 || seen[0].path != "/api/v1/inspect/defense_claw" {
				t.Fatalf("requests = %+v, want one v1 request", seen)
			}
		})
	}
	t.Run("route of a tool call", func(t *testing.T) {
		useAgentInspect(t, true, testSurfaceID, agentIDResolved)
		ctx := withAgentInspectStep(t.Context(), agentToolCallStep(" ", "", json.RawMessage(`{"command":"ls"}`), false))
		if got := agentInspectToolStepRoute(ctx, agentStepToolCall); got != agentStepToV1 {
			t.Fatalf("route = %v, want agentStepToV1", got)
		}
	})
}

// A tool step that names no tool and carries nothing to inspect is not sent
// and is recorded as the benign skip.
func TestAgentInspect_ToolStepWithoutToolOrContentIsNotSent(t *testing.T) {
	cases := []struct {
		name     string
		step     agentInspectStep
		messages []ChatMessage
	}{
		{"tool call with no arguments or messages", agentToolCallStep(" ", "", nil, false), nil},
		{"tool call with blank arguments and message", agentToolCallStep("message", "", json.RawMessage("  "), false), []ChatMessage{{Role: "user", Content: " "}}},
		{"tool result with no result or messages", agentToolResultStep(context.Background(), "message", "", ""), nil},
		{"tool result with a blank result", agentToolResultStep(context.Background(), "", "", "\n"), []ChatMessage{{Role: "tool", Content: ""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			ctx, skip := withAgentInspectSkip(withAgentInspectStep(t.Context(), tc.step))
			if v := c.Inspect(ctx, tc.messages); v != nil {
				t.Fatalf("verdict = %+v, want none", v)
			}
			if !skip.skipped.Load() {
				t.Error("the step was not recorded as not sent")
			}
			if seen := s.seen(); len(seen) != 0 {
				t.Fatalf("requests = %+v, want none", seen)
			}
		})
	}
}

// v2 sends the arguments once, so v1's aidToolCallMaxBytes does not apply.
func TestAgentInspect_ToolArgumentsPastV1LimitGoToAgentInspect(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	c := newAgentInspectTestClient(t, s)
	content := strings.Repeat("a", aidToolCallMaxBytes+1)
	step := agentToolCallStep("Write", "", json.RawMessage(`{"content":"`+content+`"}`), false)

	if v := c.Inspect(withAgentInspectStep(t.Context(), step), []ChatMessage{{Role: "user", Content: "x"}}); v == nil {
		t.Fatal("expected an Agent Inspect verdict")
	}
	seen := s.seen()
	if len(seen) != 1 || seen[0].path != agentInspectURLPath {
		t.Fatalf("requests = %d, want one Agent Inspect request", len(seen))
	}
	stepBody, _ := seen[0].body["step"].(map[string]interface{})
	tool, _ := stepBody["tool"].(map[string]interface{})
	args, _ := tool["arguments"].(map[string]interface{})
	if args["content"] != content {
		t.Fatalf("arguments were not sent whole (content length %d)", len(fmt.Sprint(args["content"])))
	}
}

// The body is measured encoded: each '<' is sent as \u003c, so 2 MiB of them
// encode past AI Defense's 10 MiB limit. The step is not sent and is reported
// as v1 reports AI Defense's 413: a failure in metrics and availability, with
// no skip recorded.
func TestAgentInspect_ToolCallPastBodyLimitIsNotSent(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
	c := newAgentInspectTestClient(t, s)
	runtime, capture := newProxyGeneratedTraceRuntime(t)
	c.bindObservabilityV8(runtime)
	var availability []error
	c.bindAvailabilityObserver(func(err error) { availability = append(availability, err) })
	step := agentToolCallStep("Write", "", json.RawMessage(`"`+strings.Repeat("<", aidToolCallMaxBytes)+`"`), false)
	correlated, _ := ciscoCorrelatedContext(t)
	ctx, skip := withAgentInspectSkip(withAgentInspectStep(correlated, step))

	if got := agentInspectToolStepRoute(ctx, agentStepToolCall); got != agentStepTooLarge {
		t.Fatalf("route = %v, want agentStepTooLarge", got)
	}
	if v := c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "x"}}); v != nil {
		t.Fatalf("verdict = %+v, want none", v)
	}
	if seen := s.seen(); len(seen) != 0 {
		t.Fatalf("requests = %d, want none", len(seen))
	}
	if skip.skipped.Load() {
		t.Error("step recorded as not sent; want it reported as a failed call")
	}
	if len(availability) != 1 || availability[0] == nil || availability[0].Error() != agentStepTooLargeDetail {
		t.Errorf("availability outcomes = %v, want one %q failure", availability, agentStepTooLargeDetail)
	}
	metrics := ciscoMetricMap(capture.metricSnapshot())
	errorsMetric := metrics[observability.TelemetryInstrumentDefenseClawCiscoErrors]
	if len(errorsMetric) != 1 || errorsMetric[0].Attributes()["defenseclaw.metric.code"] != string(gatewaylog.ErrCodeInvalidResponse) {
		t.Fatalf("Cisco error metrics = %v, want one invalid_response failure", metrics)
	}
	if connector := errorsMetric[0].CanonicalRecord().Connector(); connector != "codex" {
		t.Errorf("metric connector = %q, want codex", connector)
	}
}

func TestAgentInspect_RoutesOnlyAcceptedProducts(t *testing.T) {
	const prefix = "urn:cisco:defenseclaw:v1:cmid:device-1:product:"
	cases := []struct {
		id       string
		wantPath string
	}{
		{prefix + "anthropic.claude-code", agentInspectURLPath},
		{prefix + "openai.codex", agentInspectURLPath},
		{prefix + "anysphere.cursor", agentInspectURLPath},
		{prefix + "github.copilot", "/api/v1/inspect/defense_claw"},
		{prefix + "anthropic.claude-desktop", "/api/v1/inspect/defense_claw"},
		{prefix + "amazon.kiro", "/api/v1/inspect/defense_claw"},
		{prefix + "unknown.product", "/api/v1/inspect/defense_claw"},
		{"not-a-surface-id", "/api/v1/inspect/defense_claw"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			useAgentInspect(t, true, tc.id, agentIDResolved)
			s := &agentInspectServer{v1Body: allowV1, v2Body: allowV2}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hello"}}); v == nil {
				t.Fatal("expected a verdict")
			}
			seen := s.seen()
			if len(seen) != 1 || seen[0].path != tc.wantPath {
				t.Fatalf("requests = %+v, want one to %s", seen, tc.wantPath)
			}
			if tc.wantPath == agentInspectURLPath && seen[0].agentID != tc.id {
				t.Errorf("agent id header = %q, want %q", seen[0].agentID, tc.id)
			}
		})
	}
}

func TestAgentInspect_ToolResultPlaceholderKeepsHookTool(t *testing.T) {
	ctx := withToolResultCall(context.Background(), "Bash", nil)
	if got := agentToolResultStep(ctx, "MESSAGE", "", "out").toolName; got != "Bash" {
		t.Fatalf("toolName = %q, want the hook's tool Bash", got)
	}
}

func TestAgentInspect_RouteOffLeavesContextUntouched(t *testing.T) {
	useAgentInspect(t, false, testSurfaceID, agentIDResolved)
	ctx := context.Background()
	if got := withAgentInspectStep(ctx, agentToolCallStep("Bash", "", nil, false)); got != ctx {
		t.Fatal("route off must not add a step to the context")
	}
}

func TestAgentInspect_FirstStepWins(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	ctx := withAgentInspectStep(context.Background(), agentToolCallStep("Bash", "", nil, false))
	ctx = withAgentInspectStep(ctx, agentInspectStep{hookPoint: agentHookPreModel, stepType: agentStepModelInput})
	step, _ := agentInspectStepFromContext(ctx)
	if step.stepType != agentStepToolCall {
		t.Fatalf("step = %+v, want the first (tool_call) step", step)
	}
}

// An action this client cannot read yields no verdict: the step fails open,
// as v1 does and as Secure Client requires, instead of blocking every step of a
// tenant whose responses this client does not understand. wantAction "" means
// no verdict.
func TestNormalizeAgentInspectResponse(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantAction string
		wantFind   string
		wantRedact *bool
	}{
		{"allow", allowV2, "allow", "", nil},
		{"block with rule", `{"is_safe":false,"action":"Block","rules":[{"rule_name":"Prompt Injection"}]}`, "block", "CISCO-PROMPT-INJECTION", nil},
		{"access deny", `{"is_safe":false,"action":"Block","policy":{"decision_id":"d-1","access":"deny","matched_rule_ids":["r-1"]}}`, "block", agentAccessDenyFindingID, nil},
		{"access deny without an action", `{"policy":{"access":"deny"}}`, "block", agentAccessDenyFindingID, nil},
		{"access deny with an unknown action", `{"is_safe":true,"action":"Quarantine","policy":{"access":"DENY"}}`, "block", agentAccessDenyFindingID, nil},
		{"redact keeps v1 alert", `{"is_safe":false,"action":"Redact","redacted_content":"[x]"}`, "alert", "", nil},
		{"unknown action fails open", `{"is_safe":true,"action":"Quarantine"}`, "", "", nil},
		{"unknown action when unsafe fails open", `{"is_safe":false,"action":"Quarantine","rules":[{"rule_name":"Prompt Injection"}]}`, "", "", nil},
		{"missing action fails open", `{"is_safe":true}`, "", "", nil},
		{"missing action when unsafe fails open", `{"is_safe":false,"rules":[{"rule_name":"Prompt Injection"}]}`, "", "", nil},
		{"empty response fails open", `{}`, "", "", nil},
		{"null action fails open", `{"is_safe":true,"action":null}`, "", "", nil},
		{"blank action fails open", `{"is_safe":true,"action":"  "}`, "", "", nil},
		{"unspecified enum fails open", `{"is_safe":true,"action":"ACTION_UNSPECIFIED"}`, "", "", nil},
		{"bare prefix fails open", `{"is_safe":true,"action":"ACTION_"}`, "", "", nil},
		{"numeric unspecified fails open", `{"is_safe":true,"action":0}`, "", "", nil},
		{"numeric unknown fails open", `{"is_safe":false,"action":9}`, "", "", nil},
		{"non-string action fails open", `{"is_safe":true,"action":{"name":"Allow"}}`, "", "", nil},
		{"numeric allow", `{"is_safe":true,"action":2}`, "allow", "", nil},
		{"numeric block when safe", `{"is_safe":true,"action":1}`, "block", "", nil},
		{"numeric block when unsafe", `{"is_safe":false,"action":1}`, "block", "", nil},
		{"numeric redact keeps v1 alert", `{"is_safe":false,"action":3}`, "alert", "", nil},
		{"padded block when safe", `{"is_safe":true,"action":" Block "}`, "block", "", nil},
		{"padded block when unsafe", `{"is_safe":false,"action":" Block "}`, "block", "", nil},
		{"enum allow", `{"is_safe":true,"action":"ACTION_ALLOW"}`, "allow", "", nil},
		{"enum block when safe", `{"is_safe":true,"action":"ACTION_BLOCK"}`, "block", "", nil},
		{"enum block with rule", `{"is_safe":false,"action":"ACTION_BLOCK","rules":[{"rule_name":"Prompt Injection"}]}`, "block", "CISCO-PROMPT-INJECTION", nil},
		{"enum redact keeps v1 alert", `{"is_safe":false,"action":"ACTION_REDACT"}`, "alert", "", nil},
		{"enum in lower case, padded", `{"is_safe":true,"action":" action_allow "}`, "allow", "", nil},
		{"enum in mixed case", `{"is_safe":true,"action":"Action_Block"}`, "block", "", nil},
		{"redaction directive", `{"is_safe":true,"action":"Allow","is_redaction_enabled":false}`, "allow", "", boolPtr(false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var data map[string]interface{}
			if err := json.Unmarshal([]byte(tc.body), &data); err != nil {
				t.Fatal(err)
			}
			v := normalizeAgentInspectResponse(data)
			if tc.wantAction == "" {
				if v != nil {
					t.Fatalf("verdict = %+v, want none (fail open)", v)
				}
				return
			}
			if v == nil {
				t.Fatalf("verdict = nil, want %q", tc.wantAction)
			}
			if v.Action != tc.wantAction {
				t.Errorf("action = %q, want %q", v.Action, tc.wantAction)
			}
			if tc.wantFind != "" && (len(v.Findings) == 0 || v.Findings[0] != tc.wantFind) {
				t.Errorf("findings = %v, want %s first", v.Findings, tc.wantFind)
			}
			if (tc.wantRedact == nil) != (v.RedactionEnabled == nil) ||
				tc.wantRedact != nil && *tc.wantRedact != *v.RedactionEnabled {
				t.Errorf("RedactionEnabled = %v, want %v", v.RedactionEnabled, tc.wantRedact)
			}
		})
	}
}

// A 200 response whose action this client cannot read reaches the caller as a
// failed call with no verdict, as v1 reports a body it cannot decode: an
// invalid_response Cisco error, a failed availability outcome, and no skip, so
// the managed lane fails the step open as AI Defense unavailable.
func TestAgentInspect_UnhandledActionFailsOpen(t *testing.T) {
	for _, body := range []string{
		`{}`,
		`{"is_safe":true}`,
		`{"is_safe":false,"rules":[{"rule_name":"Prompt Injection"}]}`,
		`{"is_safe":true,"action":"Quarantine"}`,
		`{"is_safe":true,"action":"ACTION_UNSPECIFIED"}`,
	} {
		t.Run(body, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v1Body: allowV1, v2Body: body}
			c := newAgentInspectTestClient(t, s)
			runtime, capture := newProxyGeneratedTraceRuntime(t)
			c.bindObservabilityV8(runtime)
			var availability []error
			c.bindAvailabilityObserver(func(err error) { availability = append(availability, err) })
			correlated, _ := ciscoCorrelatedContext(t)
			ctx, skip := withAgentInspectSkip(correlated)

			if v := c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "hi"}}); v != nil {
				t.Fatalf("verdict = %+v, want none (fail open)", v)
			}
			if seen := s.seen(); len(seen) != 1 || seen[0].path != agentInspectURLPath {
				t.Fatalf("requests = %+v, want one Agent Inspect request and no v1 retry", seen)
			}
			if skip.skipped.Load() {
				t.Error("step recorded as not sent; want it reported as a failed call")
			}
			if len(availability) != 1 || availability[0] == nil || availability[0].Error() != ciscoInspectNoVerdictDetail {
				t.Errorf("availability outcomes = %v, want one %q failure", availability, ciscoInspectNoVerdictDetail)
			}
			metrics := ciscoMetricMap(capture.metricSnapshot())
			errorsMetric := metrics[observability.TelemetryInstrumentDefenseClawCiscoErrors]
			if len(errorsMetric) != 1 || errorsMetric[0].Attributes()["defenseclaw.metric.code"] != string(gatewaylog.ErrCodeInvalidResponse) {
				t.Fatalf("Cisco error metrics = %v, want one invalid_response failure", metrics)
			}
		})
	}
}

// Enum-named actions read as their short names end to end.
func TestAgentInspect_EnumActionsReadAsShortNames(t *testing.T) {
	for body, want := range map[string]string{
		`{"is_safe":true,"action":"ACTION_ALLOW"}`:   "allow",
		`{"is_safe":false,"action":"ACTION_BLOCK"}`:  "block",
		`{"is_safe":false,"action":"ACTION_REDACT"}`: "alert",
	} {
		t.Run(body, func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Body: body}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}}); v == nil || v.Action != want {
				t.Fatalf("verdict = %+v, want %s", v, want)
			}
		})
	}
}

func TestNormalizeAgentInspectResponse_LeavesCallerMapUnchanged(t *testing.T) {
	data := map[string]interface{}{"is_safe": false, "action": float64(1)}
	normalizeAgentInspectResponse(data)
	if data["action"] != float64(1) {
		t.Fatalf("action = %#v, want the caller's numeric 1", data["action"])
	}
}
func TestAgentInspect_RefreshesTokenOn401(t *testing.T) {
	useAgentInspect(t, true, testSurfaceID, agentIDResolved)
	var calls int
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		auths = append(auths, r.Header.Get("Authorization"))
		if calls == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, allowV2)
	}))
	t.Cleanup(srv.Close)
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{Endpoint: srv.URL, TimeoutMs: 3000},
		newFakeCloudProvider("stale", "fresh"))
	v := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}})
	if v == nil || v.Action != "allow" {
		t.Fatalf("verdict = %+v, want allow after refresh", v)
	}
	if len(auths) != 2 || auths[1] != "Bearer fresh" {
		t.Fatalf("auth headers = %v, want a retry with the fresh token", auths)
	}
}

func TestAgentInspect_NonOKFailsOpen(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			useAgentInspect(t, true, testSurfaceID, agentIDResolved)
			s := &agentInspectServer{v2Status: status, v2Body: `{"error":"x"}`}
			c := newAgentInspectTestClient(t, s)
			if v := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}}); v != nil {
				t.Fatalf("verdict = %+v, want nil (fail open)", v)
			}
		})
	}
}

func TestAgentInspectSSPEvidenceReachesVerdicts(t *testing.T) {
	payload := map[string]interface{}{
		"action": "Block", "is_safe": false,
		"profile_results": []any{map[string]any{
			"agent_control.profile_type":   "SSP_PROFILE",
			"agent_control.profile_ids":    []any{"profile-1"},
			"agent_control.profile_names":  []any{"Standard guardrails"},
			"agent_control.profile.action": "BLOCK",
			"raw_content":                  "never export",
			"agent_control.ssp_details.rules": []any{map[string]any{
				"name": "Prompt Injection", "classification": "SECURITY_VIOLATION", "matched_text": "never export",
			}},
		}},
	}
	got := normalizeAgentInspectResponse(payload)
	hook := mergeWithAIDVerdict(nil, got)
	if got.Action != "block" || hook.Action != "block" || hook.agentInspectSSPResults == "" ||
		!strings.Contains(hook.agentInspectSSPResults, "Prompt Injection") ||
		strings.Contains(hook.agentInspectSSPResults, "never export") {
		t.Fatalf("SSP evidence did not follow the verdict: %q", hook.agentInspectSSPResults)
	}
	for _, withoutSSP := range []any{nil, []any{}, []any{map[string]any{"agent_control.profile_type": "DLP_PROFILE"}}} {
		payload["profile_results"] = withoutSSP
		if v := normalizeAgentInspectResponse(payload); v.Action != "block" || v.agentInspectSSPResults != "" {
			t.Fatal("missing or unsupported profile data changed the block verdict")
		}
	}
}
