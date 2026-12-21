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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

func engageTestStop(t *testing.T, rt *EmergencyStopRuntime, d *emergencystop.Directive) {
	t.Helper()
	if _, err := emergencystop.Apply(context.Background(), d, emergencystop.ApplyOptions{
		Store: rt.Store(),
		Actor: "test:admin",
		PokeGateway: func(ctx context.Context) error {
			rt.Reload(ctx, "test")
			return nil
		},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

func TestEmergencyStopZeroGoroutinesWhenDisengaged(t *testing.T) {
	dir := t.TempDir()
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	health := NewSidecarHealth()
	rt := NewEmergencyStopRuntime(store, nil, health, nil, nil)
	defer rt.Stop()

	before := runtime.NumGoroutine()
	rt.Reload(context.Background(), "startup")
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before {
		t.Fatalf("disengaged Reload spawned goroutines: before=%d after=%d", before, after)
	}
	if rt.Snapshot() != nil {
		t.Fatal("disengaged snapshot must be nil")
	}
	snap := health.Snapshot()
	if snap.EmergencyStop == nil || snap.EmergencyStop.Details["active"] != false {
		t.Fatalf("expected /health emergency_stop active=false, got %+v", snap.EmergencyStop)
	}
}

func TestEmergencyStopHookGateLifecycleHaltAndCopilotDedupeEpoch(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = dir
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	health := NewSidecarHealth()
	rt := NewEmergencyStopRuntime(store, nil, health, func() *config.Config { return cfg }, nil)
	defer rt.Stop()

	api := NewAPIServer("127.0.0.1:0", health, nil, nil, nil, cfg)
	api.SetEmergencyStop(rt)

	// Disengaged: copilot dedupe policy has no emergency epoch; hook gate passes through.
	basePolicy := api.copilotDedupePolicy(context.Background())
	claudeConn, ok := sharedDefaultRegistry().Get("claudecode")
	if !ok {
		t.Fatal("claudecode connector missing from registry")
	}
	profile := claudeConn.(connector.HookProfileProvider).HookProfile(connector.SetupOpts{})
	if _, gated := api.emergencyStopHook(context.Background(), profile, "claudecode",
		agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}, nil, nil, nil); gated {
		t.Fatal("disengaged hook must not be gated")
	}

	// Engage deny stop for claudecode.
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema,
		ID:     "es-hook-1",
		Issuer: emergencystop.LocalAdminIssuer,
		Seq:    1,
		Action: emergencystop.ActionEngage,
		Mode:   emergencystop.ModeDeny,
		Scope:  emergencystop.Scope{Connectors: []string{"claudecode"}},
		Reason: "pause claudecode",
	})

	// Copilot dedupe key must change when epoch advances!
	engagedPolicy := api.copilotDedupePolicy(context.Background())
	if engagedPolicy == basePolicy || !strings.Contains(engagedPolicy, "es:1") {
		t.Fatalf("copilotDedupePolicy must fold emergency epoch: base=%q engaged=%q", basePolicy, engagedPolicy)
	}
	if api.copilotDedupeReplayable(context.Background(), "claudecode", agentHookRequest{}, "", agentHookResponse{Action: "allow"}) {
		t.Fatal("copilotDedupeReplayable must not replay an earlier allow while emergency stop is engaged")
	}

	// PreToolUse -> native block with RuleID EMERGENCY-STOP.
	resp, gated := api.emergencyStopHook(context.Background(), profile, "claudecode",
		agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}, []byte(`{}`), map[string]interface{}{}, nil)
	if !gated || resp.Action != "block" || len(resp.RuleIDs) != 1 || resp.RuleIDs[0] != emergencystop.RuleID {
		t.Fatalf("expected PreToolUse block with EMERGENCY-STOP, got gated=%v resp=%+v", gated, resp)
	}

	// Stop lifecycle event in deny mode -> neutral allow (no Stop loop!).
	stopResp, stopGated := api.emergencyStopHook(context.Background(), profile, "claudecode",
		agentHookRequest{HookEventName: "Stop"}, []byte(`{}`), map[string]interface{}{}, nil)
	if !stopGated || stopResp.Action != "allow" || !stopResp.WouldBlock {
		t.Fatalf("Stop lifecycle event in deny mode must return neutral allow, got gated=%v resp=%+v", stopGated, stopResp)
	}

	// Unrelated connector codex is NOT blocked.
	if _, codexGated := api.emergencyStopHook(context.Background(), connector.HookProfile{Name: "codex"}, "codex",
		agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}, []byte(`{}`), map[string]interface{}{}, nil); codexGated {
		t.Fatal("codex must not match claudecode-only stop")
	}

	// Engage halt mode -> PreToolUse emits continue:false + stopReason.
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema,
		ID:     "es-hook-halt",
		Issuer: emergencystop.LocalAdminIssuer,
		Seq:    2,
		Action: emergencystop.ActionEngage,
		Mode:   emergencystop.ModeHalt,
		Scope:  emergencystop.Scope{Connectors: []string{"claudecode"}},
		Reason: "halt claudecode",
	})
	haltResp, haltGated := api.emergencyStopHook(context.Background(), profile, "claudecode",
		agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}, []byte(`{}`), map[string]interface{}{}, nil)
	if !haltGated || haltResp.HookOutput["continue"] != false || haltResp.HookOutput["stopReason"] == "" {
		t.Fatalf("halt mode PreToolUse must emit continue:false + stopReason, got %+v", haltResp.HookOutput)
	}

	// Release -> clean resumption!
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema,
		ID:     "es-rel",
		Issuer: emergencystop.LocalAdminIssuer,
		Seq:    3,
		Action: emergencystop.ActionRelease,
		Scope:  emergencystop.Scope{All: true},
	})
	if _, gatedAfter := api.emergencyStopHook(context.Background(), profile, "claudecode",
		agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}, []byte(`{}`), map[string]interface{}{}, nil); gatedAfter {
		t.Fatal("released stop must allow clean resumption")
	}
}

func TestEmergencyStopInspectEvaluateProxyACPAndManagedRefusal(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = dir
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	health := NewSidecarHealth()
	rt := NewEmergencyStopRuntime(store, nil, health, func() *config.Config { return cfg }, nil)
	defer rt.Stop()

	api := NewAPIServer("127.0.0.1:0", health, nil, nil, nil, cfg)
	api.SetEmergencyStop(rt)

	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema,
		ID:     "es-global-deny",
		Issuer: emergencystop.LocalAdminIssuer,
		Seq:    1,
		Action: emergencystop.ActionEngage,
		Mode:   emergencystop.ModeDeny,
		Scope:  emergencystop.Scope{All: true},
		Reason: "global incident",
	})

	// 1. Direct Inspect -> HTTP 200 native block with EMERGENCY-STOP.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool", strings.NewReader(`{"tool":"Bash"}`))
	api.handleInspectTool(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("inspect status = %d, want 200", rec.Code)
	}
	var iv ToolInspectVerdict
	if err := json.Unmarshal(rec.Body.Bytes(), &iv); err != nil || iv.Action != "block" || len(iv.Findings) == 0 || iv.Findings[0] != emergencystop.RuleID {
		t.Fatalf("unexpected inspect verdict: %+v (%s)", iv, rec.Body.String())
	}

	// 2. /v1/guardrail/evaluate helper -> exact 4-field GuardrailOutput.
	out, blocked := api.emergencyStopGuardrailEvaluate(context.Background())
	if !blocked || out.Action != "block" || out.Severity != "CRITICAL" || len(out.ScannerSources) != 1 || out.ScannerSources[0] != "emergency-stop" {
		t.Fatalf("unexpected guardrail evaluate output: blocked=%v out=%+v", blocked, out)
	}

	// 3. LLM Proxy -> HTTP 200 native block (OpenAI stream + Anthropic non-stream, never 403!).
	proxy := &GuardrailProxy{cfg: &cfg.Guardrail, health: health}
	proxy.SetEmergencyStop(rt)

	openAIRec := httptest.NewRecorder()
	if !proxy.emergencyStopProxy(context.Background(), openAIRec, "chat-completions", "", "gpt-4o", true, "/v1/chat/completions", false) {
		t.Fatal("expected proxy stream block")
	}
	if openAIRec.Code != http.StatusOK || openAIRec.Header().Get("X-DefenseClaw-Blocked") != "true" || !strings.Contains(openAIRec.Body.String(), "[DONE]") {
		t.Fatalf("expected HTTP 200 SSE [DONE] block, got code=%d hdr=%v body=%q", openAIRec.Code, openAIRec.Header(), openAIRec.Body.String())
	}

	anthRec := httptest.NewRecorder()
	if !proxy.emergencyStopProxy(context.Background(), anthRec, "anthropic/v1/messages", "anthropic", "claude-sonnet-4", false, "/v1/messages", true) {
		t.Fatal("expected anthropic passthrough block")
	}
	if anthRec.Code != http.StatusOK || anthRec.Header().Get("X-DefenseClaw-Blocked") != "true" {
		t.Fatalf("expected HTTP 200 Anthropic native block, got code=%d body=%q", anthRec.Code, anthRec.Body.String())
	}

	// 4. ACP -> deny returns HTTP 200 Enforced:true decodable with DisallowUnknownFields;
	// cancel/shutdown frames stay exempt; halt triggers 403 RefusalEmergencyStop.
	acpRec := httptest.NewRecorder()
	var refusedCode string
	refuseFn := func(_, code string, _ map[string]string) { refusedCode = code }
	if !api.emergencyStopACP(context.Background(), acpRec, acp.Evaluation{Method: "session/prompt"},
		"claudecode", "default", "observe", config.ACPProfile{}, acpFrameAction{}, false, time.Now(), refuseFn) {
		t.Fatal("expected ACP deny block")
	}
	if acpRec.Code != http.StatusOK {
		t.Fatalf("ACP deny status = %d, want 200", acpRec.Code)
	}
	dec := json.NewDecoder(bytes.NewReader(acpRec.Body.Bytes()))
	dec.DisallowUnknownFields()
	var av acp.Verdict
	if err := dec.Decode(&av); err != nil || av.Action != "block" || !av.Enforced {
		t.Fatalf("ACP verdict failed DisallowUnknownFields or Enforced: err=%v verdict=%+v", err, av)
	}
	if api.emergencyStopACP(context.Background(), httptest.NewRecorder(), acp.Evaluation{Method: "session/cancel"},
		"claudecode", "default", "action", config.ACPProfile{}, acpFrameAction{}, false, time.Now(), refuseFn) {
		t.Fatal("session/cancel must be exempt from emergency stop")
	}
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-acp-halt", Issuer: emergencystop.LocalAdminIssuer, Seq: 2,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeHalt, Scope: emergencystop.Scope{All: true}, Reason: "halt",
	})
	if !api.emergencyStopACP(context.Background(), httptest.NewRecorder(), acp.Evaluation{Method: "session/prompt"},
		"claudecode", "default", "action", config.ACPProfile{}, acpFrameAction{}, false, time.Now(), refuseFn) || refusedCode != acp.RefusalEmergencyStop {
		t.Fatalf("ACP halt expected refusal code %q, got %q", acp.RefusalEmergencyStop, refusedCode)
	}

	// 5. Managed standalone gateway refuses POST /api/v1/emergency-stop with 403 managed_device.
	managedCfg := config.DefaultConfig()
	managedCfg.DeploymentMode = "managed_enterprise"
	managedCfg.Enterprise.Profile = "standalone"
	managedAPI := NewAPIServer("127.0.0.1:0", health, nil, nil, nil, managedCfg)
	managedAPI.SetEmergencyStop(rt)
	mRec := httptest.NewRecorder()
	mReq := httptest.NewRequest(http.MethodPost, emergencyStopAPIPath, strings.NewReader(`{}`))
	mReq.RemoteAddr = "127.0.0.1:12345"
	managedAPI.handleEmergencyStop(mRec, mReq)
	if mRec.Code != http.StatusForbidden || !strings.Contains(mRec.Body.String(), "managed_device") {
		t.Fatalf("managed POST /api/v1/emergency-stop = %d %q, want 403 managed_device", mRec.Code, mRec.Body.String())
	}

	// 6. Coalescer bounds retry storms within a 1-minute window.
	now := time.Unix(1700000000, 0)
	c := newEmergencyStopAuditCoalescer(func() time.Time { return now })
	key := emergencyStopCoalesceKey{layer: "hook", connector: "claudecode", directiveID: "es-1", subject: "alice"}
	emitted := 0
	for i := 0; i < 100; i++ {
		if ok, _ := c.allow(key); ok {
			emitted++
		}
	}
	if emitted != 1 {
		t.Fatalf("coalescer emitted %d rows in 100-call burst, want 1", emitted)
	}
	now = now.Add(2 * time.Minute)
	ok, suppressed := c.allow(key)
	if !ok || suppressed != 99 {
		t.Fatalf("coalescer after window: ok=%v suppressed=%d, want true/99", ok, suppressed)
	}
}

func TestBuildEmergencyStopRequestContextVerifiedIDKinds(t *testing.T) {
	ctxUID := withVerifiedSubject(context.Background(), VerifiedSubject{
		IDKind:   "posix_uid",
		UserID:   "1042",
		UserName: "alice",
		Source:   subjectSourcePeerCredentials,
	})
	reqUID := buildEmergencyStopRequestContext(ctxUID, emergencystop.SurfaceHook, "claudecode", nil, nil, nil, "", "", false)
	if reqUID.UID == nil || *reqUID.UID != 1042 || reqUID.Username != "alice" {
		t.Fatalf("posix_uid extraction failed: %+v", reqUID)
	}

	ctxSID := withVerifiedSubject(context.Background(), VerifiedSubject{
		IDKind:   "windows_sid",
		UserID:   "S-1-5-21-100-200-300-1001",
		UserName: "CORP\\bob",
		Source:   subjectSourcePeerCredentials,
	})
	reqSID := buildEmergencyStopRequestContext(ctxSID, emergencystop.SurfaceHook, "codex", nil, nil, nil, "", "", false)
	if reqSID.SID != "S-1-5-21-100-200-300-1001" || reqSID.Username != "bob" {
		t.Fatalf("windows_sid extraction failed: %+v", reqSID)
	}
}
