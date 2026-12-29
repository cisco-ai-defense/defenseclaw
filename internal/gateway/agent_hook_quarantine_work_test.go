// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

type quarantineTestInspector func(context.Context) *ScanVerdict

func (inspect quarantineTestInspector) Inspect(ctx context.Context, _ []ChatMessage) *ScanVerdict {
	return inspect(ctx)
}

func (quarantineTestInspector) bindObservabilityV8(hookLifecycleMetricV8Runtime) {}

func secureClientQuarantineTestHook(
	t *testing.T,
	ctx context.Context,
	inspector Inspector,
	projection quarantineProjectionReader,
) (*http.ServeMux, *http.Request, *APIServer) {
	t.Helper()
	installCorrelationHMACForTest(t)
	previous := secureClientQuarantineHostOS
	secureClientQuarantineHostOS = func() string { return "windows" }
	t.Cleanup(func() { secureClientQuarantineHostOS = previous })
	api := managedHookServer(inspector)
	api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
	api.scannerCfg.Gateway.Token = "test-gateway-token"
	api.scannerCfg.Guardrail.Mode = "observe"
	api.scannerCfg.ClaudeCode.Enabled = true
	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	api.SetConnectorRegistry(registry)
	api.SetHookAPITokens(map[string]string{"claudecode": "claude-quarantine-hook-token"})
	api.secureClientQuarantineProjection = projection
	mux := http.NewServeMux()
	api.registerConnectorHookRoutes(mux, api.tokenAuth)

	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/claude-code/hook",
		bytes.NewBufferString(`{"hook_event_name":"UserPromptSubmit","session_id":"quarantine-in-flight","prompt":"Make a bookmark."}`))
	req.RemoteAddr = "127.0.0.1:41213"
	req.Header.Set("Authorization", "Bearer claude-quarantine-hook-token")
	return mux, req, api
}

func TestSecureClientQuarantineCancelsInFlightHookInspection(t *testing.T) {
	for _, test := range []struct {
		name              string
		initialProjection agentquarantine.HookProjection
		initialVerified   bool
	}{
		{"verified inactive", agentquarantine.HookProjection{Version: 1}, true},
		{"initially unavailable", agentquarantine.HookProjection{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			started := make(chan context.Context, 1)
			var engaged atomic.Bool
			mux, req, _ := secureClientQuarantineTestHook(t, ctx, quarantineTestInspector(func(ctx context.Context) *ScanVerdict {
				select {
				case started <- ctx:
				case <-ctx.Done():
				}
				<-ctx.Done()
				return nil
			}), func() (agentquarantine.HookProjection, bool) {
				if engaged.Load() {
					return agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, true
				}
				return test.initialProjection, test.initialVerified
			})
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				mux.ServeHTTP(w, req)
			}()
			defer func() {
				cancel()
				<-done
			}()

			var inspecting context.Context
			select {
			case inspecting = <-started:
			case <-done:
				t.Fatalf("hook finished without inspecting: %d %s", w.Code, w.Body)
			case <-ctx.Done():
				t.Fatal("hook inspection did not start")
			}
			engaged.Store(true)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("hook did not answer after quarantine")
			}
			if !errors.Is(context.Cause(inspecting), errAgentHookQuarantined) || ctx.Err() != nil {
				t.Fatalf("inspection cause = %v, request error = %v", context.Cause(inspecting), ctx.Err())
			}
			requireQuarantinePromptBlock(t, w)
		})
	}
}

func TestSecureClientQuarantineRechecksBeforeAllow(t *testing.T) {
	for _, test := range []struct {
		name       string
		projection agentquarantine.HookProjection
		verified   bool
		wantHeader string
		wantBlock  bool
	}{
		{"engaged", agentquarantine.HookProjection{Version: 1, ClaudeCode: true}, true, "1", true},
		{"upgraded and inactive", agentquarantine.HookProjection{Version: 2}, true, "2", false},
		{"unavailable", agentquarantine.HookProjection{}, false, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var evaluated atomic.Bool
			mux, req, _ := secureClientQuarantineTestHook(t, t.Context(), quarantineTestInspector(func(context.Context) *ScanVerdict {
				evaluated.Store(true)
				return &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}
			}), func() (agentquarantine.HookProjection, bool) {
				if evaluated.Load() {
					return test.projection, test.verified
				}
				return agentquarantine.HookProjection{Version: 1}, true
			})
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if header := w.Header().Get(agentquarantine.CheckedHeader); header != test.wantHeader {
				t.Fatalf("projection verification header = %q, want %q; body %s", header, test.wantHeader, w.Body)
			}
			if test.wantBlock {
				requireQuarantinePromptBlock(t, w)
				return
			}
			var response struct {
				Action string `json:"action"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusOK || response.Action != "allow" {
				t.Fatalf("quarantine changed an unblocked hook: %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestSecureClientQuarantineRechecksAfterPolicyStages(t *testing.T) {
	var engaged atomic.Bool
	previous := hookStagePanicHook
	hookStagePanicHook = func(_ context.Context, stage string) {
		if stage == "chain" {
			engaged.Store(true)
		}
	}
	t.Cleanup(func() { hookStagePanicHook = previous })
	mux, req, _ := secureClientQuarantineTestHook(t, t.Context(), quarantineTestInspector(func(context.Context) *ScanVerdict {
		return &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}
	}), func() (agentquarantine.HookProjection, bool) {
		return agentquarantine.HookProjection{Version: 2, ClaudeCode: engaged.Load()}, true
	})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	requireQuarantinePromptBlock(t, w)
	if header := w.Header().Get(agentquarantine.CheckedHeader); header != "2" {
		t.Fatalf("projection verification header = %q, want 2", header)
	}
}

func TestSecureClientDarwinQuarantineRechecksBeforeAudit(t *testing.T) {
	for _, test := range []struct {
		name       string
		engage     agentquarantine.HookProjection
		wantAction string
	}{
		{"selected product", agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, "block"},
		{"sibling product", agentquarantine.HookProjection{Version: 2, Codex: true}, "allow"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var engaged atomic.Bool
			previous := hookStagePanicHook
			hookStagePanicHook = func(_ context.Context, stage string) {
				if stage == "secure_client_quarantine_before_audit" {
					engaged.Store(true)
				}
			}
			t.Cleanup(func() { hookStagePanicHook = previous })

			mux, req, api := secureClientQuarantineTestHook(t, t.Context(), quarantineTestInspector(func(context.Context) *ScanVerdict {
				return &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}
			}), func() (agentquarantine.HookProjection, bool) {
				if engaged.Load() {
					return test.engage, true
				}
				return agentquarantine.HookProjection{Version: 2}, true
			})
			secureClientQuarantineHostOS = func() string { return "darwin" }
			fixture := newManagedHookAuditFixtureForExportingToInDir(t, testenv.PrivateTempDir(t), "claudecode", nil, nil)
			api.store, api.logger = fixture.store, fixture.api.logger

			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if !engaged.Load() || w.Code != http.StatusOK || w.Header().Get(agentquarantine.CheckedHeader) != "2" {
				t.Fatalf("final projection not checked: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body)
			}
			var response struct {
				Action string `json:"action"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Action != test.wantAction {
				t.Fatalf("response action=%q, want %q: %s", response.Action, test.wantAction, w.Body)
			}
			row := newestHookDecision(t, fixture.store, "quarantine-in-flight")
			if row.Structured["action"] != response.Action {
				t.Fatalf("audited action=%v, want wire action %q", row.Structured["action"], response.Action)
			}
			if test.wantAction == "block" {
				requireQuarantinePromptBlock(t, w)
				if row.Structured["reason"] != agentquarantine.Message {
					t.Fatalf("audited reason=%v, want quarantine reason", row.Structured["reason"])
				}
			}
		})
	}
}

func requireQuarantinePromptBlock(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var response struct {
		Action string `json:"action"`
		Native struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		} `json:"claude_code_output"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || response.Action != "block" ||
		response.Native.Decision != "block" || response.Native.Reason != agentquarantine.Message {
		t.Fatalf("quarantine did not yield a native block: %d %s", w.Code, w.Body)
	}
}

func TestQuarantineWorkCancelsOnlySelectedProduct(t *testing.T) {
	var c hookWorkCancellation
	var claudeBlocked atomic.Bool
	read := func() (agentquarantine.HookProjection, bool) {
		return agentquarantine.HookProjection{Version: 1, ClaudeCode: claudeBlocked.Load()}, true
	}
	parent := context.Background()
	claude, finishClaude := c.begin(parent, "claudecode", "UserPromptSubmit", read, time.Millisecond)
	defer finishClaude()
	secondClaude, finishSecondClaude := c.begin(parent, "claudecode", "PreToolUse", read, time.Millisecond)
	defer finishSecondClaude()
	codex, finishCodex := c.begin(parent, "codex", "PreToolUse", read, time.Millisecond)
	defer finishCodex()

	workerDone := make(chan error, 1)
	go func() {
		<-claude.Done()
		workerDone <- context.Cause(claude)
	}()
	claudeBlocked.Store(true)
	select {
	case err := <-workerDone:
		if !errors.Is(err, errAgentHookQuarantined) {
			t.Fatalf("Claude evaluation cause = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Claude evaluation kept running")
	}
	select {
	case <-secondClaude.Done():
	case <-time.After(time.Second):
		t.Fatal("second Claude evaluation kept running")
	}
	if !finishClaude() || !finishSecondClaude() {
		t.Fatal("finished Claude evaluation lost quarantine verdict")
	}
	if parent.Err() != nil || codex.Err() != nil || finishCodex() || c.watch != nil {
		t.Fatal("quarantine affected another product, parent, or left the watcher active")
	}
}

func TestQuarantineWorkRequiresVerifiedProjection(t *testing.T) {
	var c hookWorkCancellation
	parent := context.Background()
	untrusted := func() (agentquarantine.HookProjection, bool) {
		return agentquarantine.HookProjection{Version: 1, Codex: true}, false
	}
	work, finish := c.begin(parent, "codex", "PreToolUse", untrusted, time.Hour)
	defer finish()
	c.refresh(c.watch, untrusted)
	if work.Err() != nil || finish() {
		t.Fatal("untrusted update cancelled an active request")
	}
}

func TestQuarantineWorkIgnoresUnsupportedEvent(t *testing.T) {
	var c hookWorkCancellation
	read := func() (agentquarantine.HookProjection, bool) {
		t.Fatal("unsupported event read the projection")
		return agentquarantine.HookProjection{}, false
	}
	parent := context.Background()
	work, finish := c.begin(parent, "codex", "Stop", read, time.Hour)
	if work != parent || finish() || c.watch != nil {
		t.Fatal("unsupported Codex Stop event was tracked or interrupted")
	}
}

func TestQuarantineWorkIgnoresReadForRequestsAdmittedAfterRelease(t *testing.T) {
	var c hookWorkCancellation
	parent := context.Background()
	inactive := func() (agentquarantine.HookProjection, bool) {
		return agentquarantine.HookProjection{Version: 1}, true
	}
	beforeRelease, finishBefore := c.begin(parent, "codex", "PreToolUse", inactive, time.Hour)
	defer finishBefore()
	watch := c.watch
	reading, resumeRead, refreshed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(refreshed)
		c.refresh(watch, func() (agentquarantine.HookProjection, bool) {
			close(reading)
			<-resumeRead
			return agentquarantine.HookProjection{Version: 1, Codex: true}, true
		})
	}()
	<-reading
	afterRelease, finishAfter := c.begin(parent, "codex", "PreToolUse", inactive, time.Hour)
	defer finishAfter()
	close(resumeRead)
	<-refreshed
	if !errors.Is(context.Cause(beforeRelease), errAgentHookQuarantined) || !finishBefore() {
		t.Fatal("request present before observed engagement was not blocked")
	}
	if afterRelease.Err() != nil || finishAfter() {
		t.Fatal("old read cancelled a new request admitted after release")
	}
}
