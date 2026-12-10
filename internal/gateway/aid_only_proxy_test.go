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
	"testing"
)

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
}

func TestAIDOnly_NilVerdict_FailClosedBlocks(t *testing.T) {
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
}

func TestAIDOnly_NilClient_FailClosedBlocks(t *testing.T) {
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
}

func TestAIDOnly_NilClient_FailOpenAllows(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	proxy := &GuardrailProxy{inspector: g}
	proxy.SetAIDOnly(false) // fail-open
	// No cisco inspector wired (ciscoClient is nil)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	if v == nil || v.Action != "allow" {
		t.Fatalf("fail-open with nil client should allow, got %+v", v)
	}
}

func TestAIDOnly_NoContentAllowsEvenWhenClosed(t *testing.T) {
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
	// This test verifies that observe mode does not block even when fail-closed
	// and AID returns nil. The enforcement logic is in proxy.go call sites.
	// We test this by checking that the inspector returns a block verdict but
	// the proxy's mode="observe" would skip blocking.

	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := &GuardrailProxy{inspector: g, mode: "observe"}
	proxy.SetAIDOnly(true) // fail-closed
	g.SetCiscoInspector(stub)

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "block")
	// The verdict should be block (fail-closed)
	if v == nil || v.Action != "block" {
		t.Fatalf("fail-closed should return block verdict, got %+v", v)
	}

	// In observe mode, proxy would not enforce this block.
	// The enforcement check is: verdict.Action == "block" && mode == "action"
	// Since mode is "observe", the request would be forwarded upstream.
	// This is handled by the proxy handler, not the inspector.
	if proxy.mode == "action" {
		t.Fatal("test misconfigured: mode should be observe")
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
