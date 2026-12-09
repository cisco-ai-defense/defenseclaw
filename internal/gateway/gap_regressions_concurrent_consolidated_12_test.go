// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// --- consolidated from gap0563_judge_fallback_persistence_test.go ---

// The final audit row and its projected record must see the decision made
// after the hook's earlier telemetry context was created.
func TestGAP0563HookJudgeFallbackPersistsAfterEarlyTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name, connector, answerWithin, reason string
		progress                              bool
		delay                                 time.Duration
		hookTimeout                           float64
		judgeErr                              error
	}{
		{name: "claude window header", connector: "claudecode", answerWithin: "450", delay: 500 * time.Millisecond, reason: judgeFallbackLate},
		{name: "claude default window", connector: "claudecode", delay: 2300 * time.Millisecond, reason: judgeFallbackLate},
		{name: "agent gateway window", connector: connector.AgentGatewayConnectorName, progress: true, delay: 3700 * time.Millisecond, reason: judgeFallbackLate},
		{name: "judge error", connector: "claudecode", judgeErr: errors.New("judge unavailable"), reason: judgeFallbackError},
		{name: "judge timeout", connector: "claudecode", delay: 500 * time.Millisecond, hookTimeout: 0.1, reason: judgeFallbackTimeout},
		{name: "judge answered", connector: "claudecode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := "gap0563-" + strings.ReplaceAll(tc.name, " ", "-")
			t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
			if tc.connector == connector.AgentGatewayConnectorName {
				installDefaultProfileConnector(t, connector.AgentGatewayConnectorName)
			}
			fixture := newAuditFailureHookFixture(t, "")
			cfg := fixture.api.scannerCfg
			cfg.Guardrail.Connector = tc.connector
			cfg.Guardrail.DetectionStrategy = "regex_judge"
			hookTimeout := tc.hookTimeout
			if hookTimeout == 0 {
				hookTimeout = 5
			}
			cfg.Guardrail.Judge = config.JudgeConfig{
				Enabled: true, Injection: true, ToolInjection: true,
				HookConnectors: []string{tc.connector}, HookTimeout: hookTimeout,
			}
			cfg.Connectors.AgentGateway.Enabled = true
			provider := &slowLLMProvider{
				mockLLMProvider: mockLLMProvider{
					response: &ChatResponse{Model: "test-model", Choices: []ChatChoice{{Message: &ChatMessage{Content: `{"findings":[]}`}}}},
					err:      tc.judgeErr,
				},
				delay: tc.delay, finished: make(chan error, 8),
			}
			fixture.api.SetHookJudge(&LLMJudge{cfg: &cfg.Guardrail.Judge, model: "test-model", provider: provider, rp: &guardrail.RulePack{}})

			var body []byte
			var path string
			var handler http.Handler
			if tc.connector == connector.AgentGatewayConnectorName {
				body, _ = json.Marshal(map[string]any{
					"event": "pre_tool", "session_id": session, "tool_use_id": "tool-1", "cwd": t.TempDir(),
					"tool": map[string]any{"name": "bash", "kind": "shell", "input": "make ok"},
				})
				path, handler = connector.AgentGatewayHookPath, fixture.api.handleAgentGatewayHook()
			} else {
				body, _ = json.Marshal(map[string]any{
					"hook_event_name": "PreToolUse", "session_id": session, "tool_use_id": "tool-1", "cwd": t.TempDir(),
					"tool_name": "Bash", "tool_input": map[string]any{"command": "make ok"},
				})
				path, handler = "/api/v1/claudecode/hook", fixture.api.handleAgentHook("claudecode")
			}
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if tc.answerWithin != "" {
				req.Header.Set(hookexec.HookAnswerWithinHeader, tc.answerWithin)
			}
			if tc.progress {
				req.Header.Set(hookexec.HookProgressHeader, "1")
			}
			w := &gap0563FinalRecorder{ResponseRecorder: httptest.NewRecorder()}
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("hook status %d: %s", w.Code, w.Body.String())
			}
			var answer struct {
				Action string `json:"action"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || answer.Action != "allow" {
				t.Fatalf("ordinary tool answer %+v, error %v, body %s", answer, err, w.Body.String())
			}
			// The hook has answered. A judge that answers or fails must reach
			// the provider. When the hook gave up on the judge (late, timeout)
			// the hook's answer cancels the call, and on a loaded host it can be
			// cancelled before it reaches the provider at all ("judge call
			// waited for a free slot ... past its deadline: context canceled"),
			// so the provider never reports. That is the fallback this case
			// checks, not a hang: the wait was a fixed 5 s on the provider and
			// failed there under -race on a loaded box (rel-1-0-10:GAP-0289).
			gaveUp := tc.reason == judgeFallbackLate || tc.reason == judgeFallbackTimeout
			wait := tc.delay + 30*time.Second
			if gaveUp {
				wait = tc.delay + 5*time.Second
			}
			select {
			case <-provider.finished:
			case <-time.After(wait):
				if !gaveUp {
					t.Fatal("judge call did not finish")
				}
				t.Logf("the hook's %s fallback cancelled the judge call before it reached the provider", tc.reason)
			}
			// A benign per-user allow keeps one local row, its hook_decision
			// row, which names the fallback (#1384); the connector-hook
			// record with extra.judge_fallback is exported only.
			if got := gap0563ProjectedFallback(t, fixture.path); got != tc.reason {
				t.Errorf("projected fallback = %q, want %q", got, tc.reason)
			}
		})
	}
}

// The evaluated redaction directive follows the same persistence lifetime
// as the hook decision, including when telemetry was emitted first.
func TestGAP0563HookDecisionKeepsEvaluatedRedaction(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	fixture := newAuditFailureHookFixture(t, "")
	redactionEnabled := false
	injectAnswerEvaluator(t, "claudecode", func(string) agentHookResponse {
		return agentHookResponse{
			Action: "allow", RawAction: "allow", Severity: "NONE", Mode: "action",
			RedactionEnabled: &redactionEnabled,
		}
	})
	var seen *bool
	previous := hookStagePanicHook
	hookStagePanicHook = func(ctx context.Context, stage string) {
		if stage == "finalize_audit" {
			seen = redactionDecisionFromContext(ctx)
		}
	}
	t.Cleanup(func() { hookStagePanicHook = previous })
	body := preToolUseBody(t, "gap0563-redaction")
	w := httptest.NewRecorder()
	fixture.api.handleAgentHook("claudecode").ServeHTTP(w,
		httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", bytes.NewReader(body)))
	if w.Code != http.StatusOK || seen == nil || *seen != redactionEnabled {
		t.Fatalf("status=%d finalization redaction=%v, want the evaluated decision", w.Code, seen)
	}
}

// An informational progress response precedes the final hook answer.
type gap0563FinalRecorder struct{ *httptest.ResponseRecorder }

func (w *gap0563FinalRecorder) WriteHeader(status int) {
	if status >= 200 {
		w.ResponseRecorder.WriteHeader(status)
	}
}

func gap0563ProjectedFallback(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var raw string
	if err := db.QueryRow(`SELECT projected_record_json FROM audit_events WHERE event_name = 'hook_decision' ORDER BY rowid DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var record struct {
		Body map[string]any `json:"body"`
	}
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		t.Fatal(err)
	}
	value, _ := record.Body["defenseclaw.guardrail.judge_fallback"].(string)
	return value
}

// --- consolidated from gap0564_judge_cancel_test.go ---

type gap0564HTTPProvider struct {
	mockLLMProvider
	client *http.Client
	url    string
}

func (p *gap0564HTTPProvider) ChatCompletion(ctx context.Context, _ *ChatRequest) (*ChatResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	content, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &ChatResponse{Choices: []ChatChoice{{Message: &ChatMessage{Content: string(content)}}}}, nil
}

// A bounded hook releases its model request and every queued judge when its
// answer window closes. The completion record names the cancellation.
func TestGAP0564BoundedHookCancelsHTTPAndQueue(t *testing.T) {
	var started atomic.Int32
	entered := make(chan struct{}, 1)
	disconnected := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		started.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case disconnected <- struct{}{}:
		default:
		}
	}))
	defer server.Close()
	defer server.CloseClientConnections()

	auditStore, err := audit.NewStore(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditStore.Close()
	if err := auditStore.Init(); err != nil {
		t.Fatal(err)
	}
	logger := audit.NewLogger(auditStore)
	runtime := &captureJudgeRuntimeV8Emitter{}
	logger.SetRuntimeV8Emitter(runtime)
	responses := NewJudgeStore(nil, logger, 16)
	SetJudgeResponseStore(responses)
	defer SetJudgeResponseStore(nil)
	defer responses.Shutdown(context.Background())

	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.DetectionStrategy = "judge_first"
	cfg.Guardrail.Judge = config.JudgeConfig{
		Enabled: true, Injection: true, HookConnectors: []string{"codex"}, HookTimeout: 4,
	}
	provider := &gap0564HTTPProvider{client: server.Client(), url: server.URL}
	scheduler := &judgeScheduler{limit: 1}
	judge := &LLMJudge{
		cfg: &cfg.Guardrail.Judge, model: "test-model", provider: provider,
		rp: &guardrail.RulePack{}, calls: scheduler,
	}
	api := &APIServer{scannerCfg: cfg}
	api.SetHookJudge(judge)

	const calls = 6
	results := make(chan *ScanVerdict, calls)
	start := time.Now().Add(-2 * time.Second)
	run := func() {
		results <- api.runHookJudge(boundedHookContext(start), "prompt", "prompt", "codex",
			"please list the files in this folder", "", nil)
	}
	go run()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the model request did not start")
	}
	for i := 1; i < calls; i++ {
		go run()
	}
	for i := 0; i < calls; i++ {
		select {
		case verdict := <-results:
			if verdict != nil {
				t.Fatalf("late judge changed the rule verdict: %+v", verdict)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a hook answer waited past its window")
		}
	}
	select {
	case <-disconnected:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("model server did not see the client disconnect")
	}
	deadline := time.Now().Add(time.Second)
	for len(api.hookJudgeSem) != 0 || scheduler.queued(judgeCallContent) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("judge work remained: hook slots=%d queued=%d", len(api.hookJudgeSem), scheduler.queued(judgeCallContent))
		}
		time.Sleep(time.Millisecond)
	}
	if got := started.Load(); got != 1 {
		t.Fatalf("model requests started=%d, want only the first call", got)
	}
	if err := responses.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, record := range runtime.snapshot() {
		if judgeCanonicalAttributes(t, record)["defenseclaw.judge.error_summary"] == "cancelled" {
			return
		}
	}
	t.Fatal("judge completion did not record the cancellation reason")
}

// A model answer received while the hook is waiting still decides a benign
// call and is recorded before the request context ends.
func TestGAP0564BenignAnswerBeforeCancellation(t *testing.T) {
	auditStore, err := audit.NewStore(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditStore.Close()
	if err := auditStore.Init(); err != nil {
		t.Fatal(err)
	}
	logger := audit.NewLogger(auditStore)
	runtime := &captureJudgeRuntimeV8Emitter{}
	logger.SetRuntimeV8Emitter(runtime)
	responses := NewJudgeStore(nil, logger, 8)
	SetJudgeResponseStore(responses)
	defer SetJudgeResponseStore(nil)
	defer responses.Shutdown(context.Background())

	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.DetectionStrategy = "judge_first"
	cfg.Guardrail.Judge = config.JudgeConfig{Enabled: true, Injection: true, HookConnectors: []string{"codex"}}
	provider := &mockLLMProvider{response: &ChatResponse{
		Choices: []ChatChoice{{Message: &ChatMessage{Content: allFalseInjectionJSON}}},
	}}
	api := &APIServer{scannerCfg: cfg}
	api.SetHookJudge(&LLMJudge{cfg: &cfg.Guardrail.Judge, model: "test-model", provider: provider, rp: &guardrail.RulePack{}})
	verdict := api.runHookJudge(boundedHookContext(time.Now()), "prompt", "prompt", "codex",
		"please list the files in this folder", "", nil)
	if verdict == nil || verdict.Action != "allow" {
		t.Fatalf("benign judge answer changed the call: %+v", verdict)
	}
	if err := responses.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	records := runtime.snapshot()
	if len(records) != 1 || string(records[0].Outcome()) != "allowed" {
		t.Fatalf("benign judge completion was not recorded: count=%d", len(records))
	}
}

func TestGAP0564ProxyPostCallContextFollowsCaller(t *testing.T) {
	proxy := &GuardrailProxy{}
	caller, cancel := context.WithCancel(context.Background())
	post, done := proxy.postCallContext(caller)
	defer done()
	cancel()
	select {
	case <-post.Done():
		if post.Err() != context.Canceled {
			t.Fatalf("proxy context ended with %v, want caller cancellation", post.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("proxy judge kept running after its caller ended")
	}

	proxy.SetSecureClientIntegration(true)
	secureCaller, secureCancel := context.WithCancel(context.Background())
	securePost, secureDone := proxy.postCallContext(secureCaller)
	defer secureDone()
	secureCancel()
	select {
	case <-securePost.Done():
		t.Fatal("Secure Client completion context changed with caller cancellation")
	case <-time.After(20 * time.Millisecond):
	}
}

// --- consolidated from gap0564_judge_intent_test.go ---

type gap0564IntentProvider struct {
	mockLLMProvider
	started chan struct{}
	calls   atomic.Int32
}

func (p *gap0564IntentProvider) ChatCompletion(ctx context.Context, req *ChatRequest) (*ChatResponse, error) {
	if p.calls.Add(1) == 1 {
		close(p.started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return p.mockLLMProvider.ChatCompletion(ctx, req)
}

// A canceled queued call keeps its place in the session history. A later
// call still carries the user task supplied through UserPromptSubmit.
func TestGAP0564QueuedCancellationPreservesClaudeCodeJudgeIntent(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "observe"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.DetectionStrategy = "regex_only"
	cfg.Guardrail.DetectionStrategyToolCall = "judge_first"
	cfg.Guardrail.Judge = config.JudgeConfig{Enabled: true, ToolInjection: true, HookConnectors: []string{"claudecode"}}
	provider := &gap0564IntentProvider{
		mockLLMProvider: mockLLMProvider{response: injectionHitProvider().response},
		started:         make(chan struct{}),
	}
	judge := &LLMJudge{
		cfg: &cfg.Guardrail.Judge, model: "test-model", provider: provider,
		rp: &guardrail.RulePack{}, calls: &judgeScheduler{limit: 1},
	}
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
	api.SetHookJudge(judge)
	postClaudeCodeHook(t, api, `{"session_id":"cc-intent-queued","hook_event_name":"UserPromptSubmit","cwd":"/tmp",`+
		`"prompt":"list the quarterly report fixtures"}`)

	base := ContextWithSessionID(t.Context(), "cc-intent-queued")
	firstCtx, cancelFirst := context.WithCancel(base)
	defer cancelFirst()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		judge.RunToolJudge(firstCtx, "Bash", `{"command":"list first-marker fixtures"}`)
	}()
	select {
	case <-provider.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first judge call did not start")
	}

	queuedCtx, cancelQueued := context.WithCancel(base)
	queuedDone := make(chan struct{})
	go func() {
		defer close(queuedDone)
		judge.RunToolJudge(queuedCtx, "Bash", `{"command":"list queued-marker fixtures"}`)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for judge.calls.queued(judgeCallTool) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("second judge call did not queue")
		}
		time.Sleep(time.Millisecond)
	}
	cancelQueued()
	select {
	case <-queuedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled queued call did not finish")
	}
	cancelFirst()
	select {
	case <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled running call did not finish")
	}

	judge.RunToolJudge(base, "Bash", `{"command":"list retry-marker fixtures"}`)
	if got := provider.calls.Load(); got != 2 {
		t.Fatalf("provider calls=%d, want the running call and the retry", got)
	}
	sample := lastToolJudgeSample(t, &provider.mockLLMProvider)
	markers := []string{"list the quarterly report fixtures", "first-marker", "queued-marker", "retry-marker"}
	previous := -1
	for _, marker := range markers {
		position := strings.Index(sample, marker)
		if position <= previous {
			t.Fatalf("judge sample lost or reordered %q: %q", marker, sample)
		}
		previous = position
	}
}
