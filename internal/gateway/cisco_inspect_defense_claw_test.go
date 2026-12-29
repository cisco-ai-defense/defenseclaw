// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
)

// fakeCloudProvider is a scriptable cloudreg.Provider used to drive the
// managed inspection client without loading a real dylib. Token()
// returns the head of the tokens slice; Invalidate() drops the head
// and bumps invalidateCount so tests can assert refresh flows.
type fakeCloudProvider struct {
	mu              chan struct{}
	tokens          []string
	invalidateCount int32
	afterInvalidate int32
	operationBudget time.Duration
}

func newFakeCloudProvider(tokens ...string) *fakeCloudProvider {
	p := &fakeCloudProvider{
		mu:     make(chan struct{}, 1),
		tokens: append([]string(nil), tokens...),
	}
	p.mu <- struct{}{}
	return p
}

func (p *fakeCloudProvider) lock()   { <-p.mu }
func (p *fakeCloudProvider) unlock() { p.mu <- struct{}{} }

func (p *fakeCloudProvider) Token(_ context.Context) (string, error) {
	p.lock()
	defer p.unlock()
	if len(p.tokens) == 0 {
		return "", errors.New("fake: token exhausted")
	}
	return p.tokens[0], nil
}

func (p *fakeCloudProvider) Refresh(_ context.Context) error { return nil }

func (p *fakeCloudProvider) TokenAfterInvalidation(ctx context.Context, operationTimeout time.Duration) (string, error) {
	atomic.AddInt32(&p.afterInvalidate, 1)
	p.operationBudget = operationTimeout
	return p.Token(ctx)
}

func (p *fakeCloudProvider) Invalidate() {
	atomic.AddInt32(&p.invalidateCount, 1)
	p.lock()
	defer p.unlock()
	if len(p.tokens) > 0 {
		p.tokens = p.tokens[1:]
	}
}

// TestDefenseClawInspect_WireShape asserts the outbound HTTP request
// matches the DefenseClawInspect proto contract from
// ai-common/protos/ai_defense/inspection/v1/inspection.proto: POST
// /api/v1/inspect/defense_claw with Authorization: Bearer <cmid_token>,
// messages[].content as {"text": ...}, and no device_id / dc_metadata.
func TestDefenseClawInspect_WireShape(t *testing.T) {
	var (
		gotMethod   string
		gotPath     string
		gotAuth     string
		gotAPIKey   string
		gotBody     []byte
		requestSeen bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("X-Cisco-AI-Defense-API-Key")
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		requestSeen = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":false,"action":"Block","rules":[{"rule_name":"Prompt Injection","classification":"SECURITY_VIOLATION"}],"is_redaction_enabled":false}`)
	}))
	t.Cleanup(srv.Close)

	prov := newFakeCloudProvider("cmid-token-1")
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, prov)
	if c == nil {
		t.Fatal("expected non-nil client")
	}

	verdict := c.Inspect(t.Context(), []ChatMessage{
		{Role: "system", Content: "You are a helpful assistant."},
		{Role: "user", Content: "hello"},
	})
	if !requestSeen {
		t.Fatal("expected server to receive a request")
	}
	if verdict == nil {
		t.Fatal("expected non-nil verdict on 200 response")
	}

	// Path + method
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/api/v1/inspect/defense_claw" {
		t.Errorf("path = %q, want /api/v1/inspect/defense_claw", gotPath)
	}
	// Bearer auth; no API-key header should have leaked in.
	if gotAuth != "Bearer cmid-token-1" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer cmid-token-1")
	}
	if gotAPIKey != "" {
		t.Errorf("X-Cisco-AI-Defense-API-Key must be absent, got %q", gotAPIKey)
	}

	// Body shape: content is {"text": ...} object, not a bare string.
	var body map[string]interface{}
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("body is not valid JSON: %v; body=%s", err, gotBody)
	}
	messages, ok := body["messages"].([]interface{})
	if !ok || len(messages) != 2 {
		t.Fatalf("messages = %v, want 2-element array", body["messages"])
	}
	for i, mRaw := range messages {
		m, ok := mRaw.(map[string]interface{})
		if !ok {
			t.Fatalf("messages[%d] not object: %v", i, mRaw)
		}
		content, ok := m["content"].(map[string]interface{})
		if !ok {
			t.Errorf("messages[%d].content must be an object (defense_claw shape), got %T (%v)", i, m["content"], m["content"])
			continue
		}
		if _, ok := content["text"].(string); !ok {
			t.Errorf("messages[%d].content.text missing or non-string: %v", i, content)
		}
	}
	if _, present := body["device_id"]; present {
		t.Errorf("device_id must NOT appear (cloud derives from token); body=%s", gotBody)
	}
	if _, present := body["dc_metadata"]; present {
		t.Errorf("dc_metadata must NOT appear (cloud derives from token); body=%s", gotBody)
	}
	// The defense_claw endpoint's tenant is the authoritative source of
	// the rule catalog for managed callers. Sending config.enabled_rules
	// triggered a 400 on every request in the preview deployment, which
	// forced doInspectHTTP into a
	// two-round-trip retry per inspection. The client MUST omit the
	// config block on this path — if a future edit reintroduces it,
	// this assertion catches the regression before it burns cycles in
	// production.
	if _, present := body["config"]; present {
		t.Errorf("config must NOT appear on the defense_claw path (tenant owns the rule catalog); body=%s", gotBody)
	}

	// Verdict: cloud action="Block" → local {Action:block, Severity:HIGH}.
	if verdict.Action != "block" {
		t.Errorf("Action = %q, want block", verdict.Action)
	}
	if verdict.Severity != "HIGH" {
		t.Errorf("Severity = %q, want HIGH", verdict.Severity)
	}
	if !strings.Contains(verdict.Reason, "Prompt Injection") {
		t.Errorf("Reason = %q, expected to include 'Prompt Injection'", verdict.Reason)
	}
}

// TestDefenseClawInspect_AgentClass checks the policy-class field on the
// managed wire with ordinary configuration, using only authenticated identity.
func TestDefenseClawInspect_AgentClass(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow","rules":[]}`)
	}))
	t.Cleanup(srv.Close)
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{Endpoint: srv.URL, TimeoutMs: 3000}, newFakeCloudProvider("token"))
	cases := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"global", t.Context(), ""},
		{"codex hook", withAuthenticatedHookConnector(t.Context(), "codex"), "DEFENSE_CLAW_AGENT_CLASS_CODEX"},
		{"cursor inspect", withAuthenticatedInspectConnector(t.Context(), "cursor"), "DEFENSE_CLAW_AGENT_CLASS_CURSOR"},
		{"claude hook", withAuthenticatedHookConnector(t.Context(), "claudecode"), "DEFENSE_CLAW_AGENT_CLASS_CLAUDECODE"},
		{"claude inspect", withAuthenticatedInspectConnector(t.Context(), "claudecode"), "DEFENSE_CLAW_AGENT_CLASS_CLAUDECODE"},
		{"matching trusted contexts", withAuthenticatedInspectConnector(withAuthenticatedHookConnector(t.Context(), "copilot"), "copilot"), "DEFENSE_CLAW_AGENT_CLASS_COPILOT"},
		{"copilot hook", withAuthenticatedHookConnector(t.Context(), "copilot"), "DEFENSE_CLAW_AGENT_CLASS_COPILOT"},
		{"copilot inspect", withAuthenticatedInspectConnector(t.Context(), "copilot"), "DEFENSE_CLAW_AGENT_CLASS_COPILOT"},
		{"unsupported", withAuthenticatedHookConnector(t.Context(), "openclaw"), ""},
		{"conflicting trusted contexts", withAuthenticatedInspectConnector(withAuthenticatedHookConnector(t.Context(), "codex"), "cursor"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if c.Inspect(tc.ctx, []ChatMessage{{Role: "user", Content: "hello"}}) == nil {
				t.Fatal("expected inspect response")
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(gotBody, &body); err != nil {
				t.Fatal(err)
			}
			got, present := body["agent_class"]
			if tc.want == "" {
				if present {
					t.Fatalf("agent_class must be absent; got %s", got)
				}
				return
			}
			var class string
			if err := json.Unmarshal(got, &class); err != nil || class != tc.want {
				t.Fatalf("agent_class = %s, err = %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestDefenseClawInspect_UnauthorizedRefreshAndRetry: on 401, the
// client must invalidate the provider's token cache and retry with a
// fresh token exactly once.
func TestDefenseClawInspect_UnauthorizedRefreshAndRetry(t *testing.T) {
	var calls int32
	var seenAuths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"detail":"token expired"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow"}`)
	}))
	t.Cleanup(srv.Close)

	prov := newFakeCloudProvider("stale-token", "fresh-token")
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, prov)
	verdict := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}})
	if verdict == nil {
		t.Fatal("expected non-nil verdict after 401 → refresh → 200 retry")
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("upstream call count = %d, want 2", got)
	}
	if got := atomic.LoadInt32(&prov.invalidateCount); got != 1 {
		t.Errorf("invalidateCount = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&prov.afterInvalidate); got != 1 || prov.operationBudget != 3*time.Second {
		t.Errorf("TokenAfterInvalidation calls/budget = %d/%s, want 1/3s", got, prov.operationBudget)
	}
	if len(seenAuths) != 2 {
		t.Fatalf("captured auths = %v, want 2 entries", seenAuths)
	}
	if seenAuths[0] != "Bearer stale-token" {
		t.Errorf("first auth = %q, want Bearer stale-token", seenAuths[0])
	}
	if seenAuths[1] != "Bearer fresh-token" {
		t.Errorf("second auth = %q, want Bearer fresh-token", seenAuths[1])
	}
	if verdict.Action != "allow" {
		t.Errorf("Action = %q, want allow after successful retry", verdict.Action)
	}
}

// TestDefenseClawInspect_ReportsTheRequestOutcome: availability follows the
// inspection request, not the token. A token with a failing AI Defense
// reports the failure; a completed inspection reports success.
func TestDefenseClawInspect_ReportsTheRequestOutcome(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow"}`)
	}))
	t.Cleanup(srv.Close)

	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{Endpoint: srv.URL, TimeoutMs: 3000},
		newFakeCloudProvider("t1"))
	var outcomes []error
	c.bindAvailabilityObserver(func(err error) { outcomes = append(outcomes, err) })

	fail.Store(true)
	if verdict := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}}); verdict != nil {
		t.Fatalf("expected no verdict from a failing AI Defense, got %#v", verdict)
	}
	if len(outcomes) != 1 || outcomes[0] == nil {
		t.Fatalf("outcomes after a 500 = %v, want one failure", outcomes)
	}

	fail.Store(false)
	if verdict := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}}); verdict == nil {
		t.Fatal("expected a verdict")
	}
	if len(outcomes) != 2 || outcomes[1] != nil {
		t.Fatalf("outcomes after a verdict = %v, want a success last", outcomes)
	}
}

// TestDefenseClawInspect_UnauthorizedTwiceReturnsNil: if the retry also
// 401s, the client must give up and return a nil verdict.
func TestDefenseClawInspect_UnauthorizedTwiceReturnsNil(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"detail":"forbidden"}`)
	}))
	t.Cleanup(srv.Close)

	prov := newFakeCloudProvider("t1", "t2", "t3")
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, prov)
	verdict := c.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "hi"}})
	if verdict != nil {
		t.Fatalf("expected nil verdict after repeated 401, got %#v", verdict)
	}
	// Client attempts once, gets 401, invalidates, retries once more,
	// still 401 → gives up. Two upstream calls.
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("upstream call count = %d, want 2", got)
	}
}

func TestDefenseClawInspect_RequestContextCancelsUpstream(t *testing.T) {
	requestStarted := make(chan struct{}, 1)
	requestCancelled := make(chan struct{}, 1)
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint: "https://inspect.example.test", TimeoutMs: 5000,
	}, newFakeCloudProvider("cmid-token"))
	c.client = &http.Client{Transport: ciscoRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		requestStarted <- struct{}{}
		<-request.Context().Done()
		requestCancelled <- struct{}{}
		return nil, request.Context().Err()
	})}

	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan *ScanVerdict, 1)
	go func() {
		result <- c.Inspect(ctx, []ChatMessage{{Role: "user", Content: "cancel"}})
	}()
	select {
	case <-requestStarted:
	case <-time.After(time.Second):
		t.Fatal("managed Cisco request did not reach the transport")
	}
	cancel()
	select {
	case <-requestCancelled:
	case <-time.After(time.Second):
		t.Fatal("managed Cisco upstream did not observe caller cancellation")
	}
	select {
	case verdict := <-result:
		if verdict != nil {
			t.Fatalf("cancelled managed request verdict=%+v, want nil", verdict)
		}
	case <-time.After(time.Second):
		t.Fatal("managed Cisco inspection did not return after cancellation")
	}
}

func TestSidecarManagedInspectorBindsActiveV8Runtime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow"}`)
	}))
	t.Cleanup(srv.Close)

	runtime, capture := newProxyGeneratedTraceRuntime(t)
	sidecar := &Sidecar{
		cfg: &config.Config{
			DeploymentMode: "managed_enterprise",
			CiscoAIDefense: config.CiscoAIDefenseConfig{Endpoint: srv.URL, TimeoutMs: 3000},
		},
		observabilityV8Lifecycle: runtime,
		cmidProviderInst:         newFakeCloudProvider("cmid-token"),
	}
	inspector := sidecar.newManagedInspector(t.Context(), "test inspector unavailable")
	if inspector == nil {
		t.Fatal("expected managed inspector")
	}
	client, ok := inspector.(*CiscoDefenseClawInspectClient)
	if !ok {
		t.Fatalf("managed inspector type=%T", inspector)
	}
	if client.observabilityV8Runtime() == nil {
		t.Fatal("managed inspector was not bound to the active v8 runtime")
	}

	ctx, _ := ciscoCorrelatedContext(t)
	verdict := inspector.Inspect(ctx, []ChatMessage{{Role: "user", Content: "hello"}})
	if verdict == nil || verdict.Action != "allow" {
		t.Fatalf("managed verdict=%+v", verdict)
	}
	metrics := ciscoMetricMap(capture.metricSnapshot())
	latencies := metrics[observability.TelemetryInstrumentDefenseClawCiscoInspectLatency]
	if len(latencies) != 1 ||
		latencies[0].Attributes()["defenseclaw.outcome"] != string(observability.OutcomeCompleted) {
		t.Fatalf("managed generated metrics=%v", metrics)
	}
	if spans := capture.snapshot(); len(spans) != 0 {
		t.Fatalf("managed client fabricated %d standalone spans", len(spans))
	}
}

// TestDefenseClawInspect_NilProviderReturnsNil: constructing with a nil
// provider yields a nil client, and calling Inspect on a nil client is
// a safe no-op.
func TestDefenseClawInspect_NilProviderReturnsNil(t *testing.T) {
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint: "https://example.invalid",
	}, nil)
	if c != nil {
		t.Fatalf("expected nil client when provider is nil, got %#v", c)
	}
}

// TestDefenseClawInspect_EmptyEndpointReturnsNil: managed installs
// missing the installer-rendered endpoint fail closed at construction.
func TestDefenseClawInspect_EmptyEndpointReturnsNil(t *testing.T) {
	prov := newFakeCloudProvider("t1")
	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{}, prov)
	if c != nil {
		t.Fatalf("expected nil client when endpoint is empty, got %#v", c)
	}
}

// Pins the PreToolUse wire shape: assistant role, tool_calls array, arguments
// as a JSON string.
func TestDefenseClawInspect_ToolCallWireShape(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow","rules":[]}`)
	}))
	t.Cleanup(srv.Close)

	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, newFakeCloudProvider("cmid-token-1"))
	if c == nil {
		t.Fatal("expected non-nil client")
	}

	args := `{"command": "rm -rf / --no-preserve-root", "description": "Clean up"}`
	toolCalls, err := json.Marshal([]map[string]interface{}{{
		"id":   "toolu_01U3wpX2FhpFTW2sozkYKVYr",
		"type": "function",
		"function": map[string]interface{}{
			"name":      "Bash",
			"arguments": args,
		},
	}})
	if err != nil {
		t.Fatalf("marshal tool calls: %v", err)
	}
	if v := c.Inspect(t.Context(), []ChatMessage{
		{Role: "assistant", ToolCalls: toolCalls},
	}); v == nil {
		t.Fatal("expected non-nil verdict on 200 response")
	}

	var payload struct {
		Messages []struct {
			Role      string `json:"role"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("unmarshal body: %v (body=%s)", err, gotBody)
	}
	if len(payload.Messages) != 1 {
		t.Fatalf("messages = %d, want 1", len(payload.Messages))
	}
	msg := payload.Messages[0]
	if msg.Role != "assistant" {
		t.Errorf("role = %q, want assistant", msg.Role)
	}
	if len(msg.ToolCalls) != 1 {
		t.Fatalf("tool_calls = %d, want 1 (body=%s)", len(msg.ToolCalls), gotBody)
	}
	call := msg.ToolCalls[0]
	if call.ID != "toolu_01U3wpX2FhpFTW2sozkYKVYr" {
		t.Errorf("tool call id = %q", call.ID)
	}
	if call.Type != "function" {
		t.Errorf("tool call type = %q, want function", call.Type)
	}
	if call.Function.Name != "Bash" {
		t.Errorf("function name = %q, want Bash", call.Function.Name)
	}
	if call.Function.Arguments != args {
		t.Errorf("arguments = %q, want %q", call.Function.Arguments, args)
	}
	var parsed struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(call.Function.Arguments), &parsed); err != nil {
		t.Fatalf("arguments is not parseable JSON: %v", err)
	}
	if parsed.Command != "rm -rf / --no-preserve-root" {
		t.Errorf("arguments.command = %q", parsed.Command)
	}
}

// Pins the tool-output wire shape: the assistant tool call, then the tool
// message with its tool_call_id and the DefenseClaw content shape, last.
func TestDefenseClawInspect_ToolResultWireShape(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow","rules":[]}`)
	}))
	t.Cleanup(srv.Close)

	c := NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{
		Endpoint:  srv.URL,
		TimeoutMs: 3000,
	}, newFakeCloudProvider("cmid-token-1"))
	if c == nil {
		t.Fatal("expected non-nil client")
	}
	const toolCalls = `[{"function":{"arguments":"{\"command\":\"ls\"}","name":"Bash"},"id":"toolu_01Result","type":"function"}]`
	if v := c.Inspect(t.Context(), []ChatMessage{
		{Role: "assistant", ToolCalls: json.RawMessage(toolCalls)},
		{Role: "tool", ToolCallID: "toolu_01Result", Content: "total 0"},
	}); v == nil {
		t.Fatal("expected non-nil verdict on 200 response")
	}

	var payload struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("unmarshal body: %v (body=%s)", err, gotBody)
	}
	want := []string{
		`{"content":{"text":""},"role":"assistant","tool_calls":` + toolCalls + `}`,
		`{"content":{"text":"total 0"},"role":"tool","tool_call_id":"toolu_01Result"}`,
	}
	if len(payload.Messages) != len(want) {
		t.Fatalf("messages = %d, want %d (body=%s)", len(payload.Messages), len(want), gotBody)
	}
	for i := range want {
		if string(payload.Messages[i]) != want[i] {
			t.Errorf("message %d = %s, want %s", i, payload.Messages[i], want[i])
		}
	}
}
