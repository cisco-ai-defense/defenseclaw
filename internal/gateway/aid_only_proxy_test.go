// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
)

// aidFailClosedSignal scans captured events for the aid_fail_closed diagnostic
// and returns its reason + severity_hint labels. Mirrors managedFailOpenSignal
// but targets the fail-closed component.
func aidFailClosedSignal(events []gatewaylog.Event) (reason, severity, decision string, ok bool) {
	for _, e := range events {
		if e.EventType != gatewaylog.EventDiagnostic || e.Diagnostic == nil ||
			e.Diagnostic.Component != "aid_fail_closed" {
			continue
		}
		r, _ := e.Diagnostic.Fields["reason"].(string)
		s, _ := e.Diagnostic.Fields["severity_hint"].(string)
		d, _ := e.Diagnostic.Fields["decision"].(string)
		return r, s, d, true
	}
	return "", "", "", false
}

// countAIDFailClosedEvents counts how many aid_fail_closed diagnostic events
// are present in the captured event list.
func countAIDFailClosedEvents(events []gatewaylog.Event) int {
	count := 0
	for _, e := range events {
		if e.EventType == gatewaylog.EventDiagnostic && e.Diagnostic != nil &&
			e.Diagnostic.Component == "aid_fail_closed" {
			count++
		}
	}
	return count
}

func TestAIDOnly_LocalHighRegexAIDAllow_Allows(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: allowVerdict("ai-defense")}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(false)
	g.SetCiscoInspector(stub)

	// Malicious prompt that would trigger local HIGH-severity detection
	v := g.Inspect(context.Background(), "prompt", maliciousPrompt, []ChatMessage{{Role: "user", Content: maliciousPrompt}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("AID allow should pass through, got %+v", v)
	}
	if stub.calls != 1 {
		t.Fatalf("expected AID consulted once, got %d calls", stub.calls)
	}
}

func TestAIDOnly_AIDBlock_Blocks(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: blockVerdict()}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(false)
	g.SetCiscoInspector(stub)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "block" {
		t.Fatalf("AID block should block, got %+v", v)
	}
	if stub.calls != 1 {
		t.Fatalf("expected AID consulted once, got %d calls", stub.calls)
	}
}

func TestAIDOnly_NilVerdict_FailOpenAllows(t *testing.T) {
	events := withCapturedEvents(t)
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(false) // fail-open
	g.SetCiscoInspector(stub)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("fail-open nil verdict should allow, got %+v", v)
	}
	if stub.calls != 1 {
		t.Fatalf("expected AID consulted once, got %d calls", stub.calls)
	}

	// Should emit managed_aid_fail_open, NOT aid_fail_closed
	reason, severity, ok := managedFailOpenSignal(*events)
	if !ok {
		t.Fatalf("no managed_aid_fail_open signal emitted; events=%+v", *events)
	}
	if reason != aidFailOpenUnavailable {
		t.Errorf("fail-open reason = %q, want %q", reason, aidFailOpenUnavailable)
	}
	if severity != "high" {
		t.Errorf("fail-open severity_hint = %q, want high", severity)
	}
	// Verify NO aid_fail_closed event
	if _, _, _, ok := aidFailClosedSignal(*events); ok {
		t.Error("fail-open should NOT emit aid_fail_closed signal")
	}
}

func TestAIDOnly_NilVerdict_FailClosedBlocks(t *testing.T) {
	events := withCapturedEvents(t)
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(true) // fail-closed
	g.SetCiscoInspector(stub)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "block" {
		t.Fatalf("fail-closed nil verdict should block, got %+v", v)
	}
	if v.Reason != "AI Defense unavailable (fail-closed)" {
		t.Errorf("fail-closed block reason: got %q, want %q", v.Reason, "AI Defense unavailable (fail-closed)")
	}
	if v.Scanner != "ai-defense" {
		t.Errorf("fail-closed block scanner: got %q, want %q", v.Scanner, "ai-defense")
	}
	if v.Severity != "HIGH" {
		t.Errorf("fail-closed block severity: got %q, want %q", v.Severity, "HIGH")
	}
	if stub.calls != 1 {
		t.Fatalf("expected AID consulted once, got %d calls", stub.calls)
	}

	// Should emit exactly one aid_fail_closed, NOT managed_aid_fail_open
	if count := countAIDFailClosedEvents(*events); count != 1 {
		t.Errorf("expected exactly 1 aid_fail_closed event, got %d", count)
	}
	reason, severity, decision, ok := aidFailClosedSignal(*events)
	if !ok {
		t.Fatalf("no aid_fail_closed signal emitted; events=%+v", *events)
	}
	if reason != aidFailOpenUnavailable {
		t.Errorf("fail-closed reason = %q, want %q", reason, aidFailOpenUnavailable)
	}
	if severity != "high" {
		t.Errorf("fail-closed severity_hint = %q, want high", severity)
	}
	if decision != "block" {
		t.Errorf("fail-closed decision = %q, want block", decision)
	}
	// Verify NO managed_aid_fail_open event
	if _, _, ok := managedFailOpenSignal(*events); ok {
		t.Error("fail-closed should NOT emit managed_aid_fail_open signal")
	}
}

func TestAIDOnly_NilClient_FailClosedBlocks(t *testing.T) {
	events := withCapturedEvents(t)
	g := NewGuardrailInspector("remote", nil, nil, "")
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(true) // fail-closed
	// No cisco inspector wired (ciscoClient is nil)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "block" {
		t.Fatalf("fail-closed with nil client should block, got %+v", v)
	}
	if v.Reason != "AI Defense unavailable (fail-closed)" {
		t.Errorf("fail-closed nil client reason: got %q, want %q", v.Reason, "AI Defense unavailable (fail-closed)")
	}
	if v.Scanner != "ai-defense" {
		t.Errorf("fail-closed nil client scanner: got %q, want %q", v.Scanner, "ai-defense")
	}

	// Should emit exactly one aid_fail_closed with reason=inspector_unwired
	if count := countAIDFailClosedEvents(*events); count != 1 {
		t.Errorf("expected exactly 1 aid_fail_closed event, got %d", count)
	}
	reason, severity, decision, ok := aidFailClosedSignal(*events)
	if !ok {
		t.Fatalf("no aid_fail_closed signal emitted; events=%+v", *events)
	}
	if reason != aidFailOpenUnwired {
		t.Errorf("fail-closed nil client reason = %q, want %q", reason, aidFailOpenUnwired)
	}
	if severity != "high" {
		t.Errorf("fail-closed severity_hint = %q, want high", severity)
	}
	if decision != "block" {
		t.Errorf("fail-closed decision = %q, want block", decision)
	}
}

func TestAIDOnly_NilClient_FailOpenAllows(t *testing.T) {
	events := withCapturedEvents(t)
	g := NewGuardrailInspector("remote", nil, nil, "")
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(false) // fail-open
	// No cisco inspector wired (ciscoClient is nil)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("fail-open with nil client should allow, got %+v", v)
	}

	// Should emit managed_aid_fail_open with reason=inspector_unwired
	reason, severity, ok := managedFailOpenSignal(*events)
	if !ok {
		t.Fatalf("no managed_aid_fail_open signal emitted; events=%+v", *events)
	}
	if reason != aidFailOpenUnwired {
		t.Errorf("fail-open nil client reason = %q, want %q", reason, aidFailOpenUnwired)
	}
	if severity != "high" {
		t.Errorf("fail-open severity_hint = %q, want high", severity)
	}
}

func TestAIDOnly_NoContentAllowsEvenWhenClosed(t *testing.T) {
	events := withCapturedEvents(t)
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(true) // fail-closed
	g.SetCiscoInspector(stub)

	// Empty messages slice
	v := g.Inspect(context.Background(), "prompt", "", []ChatMessage{}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("no content should allow even when fail-closed, got %+v", v)
	}
	if stub.calls != 0 {
		t.Fatalf("expected AID not called for empty messages, got %d calls", stub.calls)
	}

	// Should emit managed_aid_fail_open with reason=no_content, severity=info
	reason, severity, ok := managedFailOpenSignal(*events)
	if !ok {
		t.Fatalf("no managed_aid_fail_open signal emitted; events=%+v", *events)
	}
	if reason != aidFailOpenNoContent {
		t.Errorf("no-content reason = %q, want %q", reason, aidFailOpenNoContent)
	}
	if severity != "info" {
		t.Errorf("no-content severity_hint = %q, want info", severity)
	}
	// Verify NO aid_fail_closed event (no_content always allows)
	if _, _, _, ok := aidFailClosedSignal(*events); ok {
		t.Error("no_content should NOT emit aid_fail_closed signal")
	}
}

func TestAIDOnly_MidStreamPassesThrough(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(true) // fail-closed
	g.SetCiscoInspector(stub)

	v := g.InspectMidStream(context.Background(), "completion", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("mid-stream should always allow, got %+v", v)
	}
	if stub.calls != 0 {
		t.Fatalf("expected AID not called for mid-stream, got %d calls", stub.calls)
	}
}

func TestAIDOnly_ObserveModeNeverBlocks(t *testing.T) {
	// Test that observe mode forwards the request upstream even when AID is
	// unavailable and fail-closed mode would otherwise block. We build a real
	// GuardrailInspector with SetAIDOnly(true), configure it to return a block
	// verdict (AID unavailable), and send a chat completion request through the
	// proxy's handleChatCompletion. In observe mode, the upstream provider
	// should be called and return its response (not a block message).

	prov := &mockProvider{}
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil} // AID unavailable
	g.SetCiscoInspector(stub)

	proxy := newTestProxy(t, prov, g, "observe")
	proxy.SetAIDOnly(true) // fail-closed

	reqBody := mustJSON(t, map[string]interface{}{
		"model":    "gpt-4",
		"messages": []map[string]interface{}{{"role": "user", "content": "hello"}},
	})

	rec := postChat(t, proxy, reqBody)

	// In observe mode, even with fail-closed block verdict, the request is
	// forwarded to the upstream provider.
	if prov.getLastReq() == nil {
		t.Fatal("observe mode should forward request to provider, but provider was not called")
	}
	if rec.Code != 200 {
		t.Errorf("observe mode response code = %d, want 200", rec.Code)
	}

	// Response should be the provider's normal completion, not a block message
	var resp ChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ID == "chatcmpl-blocked" {
		t.Error("observe mode should NOT return blocked response ID")
	}
}

func TestAIDOnly_ActionModeBlocks(t *testing.T) {
	// Twin test: action mode + fail-closed + AID unavailable should block WITHOUT
	// forwarding to the upstream provider. The response should be a block message.

	prov := &mockProvider{}
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil} // AID unavailable
	g.SetCiscoInspector(stub)

	proxy := newTestProxy(t, prov, g, "action")
	proxy.SetAIDOnly(true) // fail-closed

	reqBody := mustJSON(t, map[string]interface{}{
		"model":    "gpt-4",
		"messages": []map[string]interface{}{{"role": "user", "content": "hello"}},
	})

	rec := postChat(t, proxy, reqBody)

	// In action mode + fail-closed, block verdict prevents upstream call
	if prov.getLastReq() != nil {
		t.Error("action mode + fail-closed should NOT forward request to provider")
	}
	if rec.Code != 200 {
		t.Errorf("action mode response code = %d, want 200 (blocked response is still 200)", rec.Code)
	}

	// Response should be a blocked response (ID = "chatcmpl-blocked")
	var resp ChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ID != "chatcmpl-blocked" {
		t.Errorf("action mode + fail-closed should return blocked response ID, got %q", resp.ID)
	}
}

func TestManaged_NilVerdictStillFailsOpen(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetManagedInspection(true, stub)
	// No SetAIDFailClosed, so aidFailClosed should be false

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("managed_enterprise without aid_only should fail open, got %+v", v)
	}
	if stub.calls != 1 {
		t.Fatalf("expected AID consulted once, got %d calls", stub.calls)
	}
}
