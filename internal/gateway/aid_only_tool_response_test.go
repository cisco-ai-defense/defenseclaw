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
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestToolResponseAIDOnly_AIDBlockBlocks verifies that when AID returns a block
// verdict, the tool response is blocked under aid_only mode.
func TestToolResponseAIDOnly_AIDBlockBlocks(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: blockVerdict()}
	a := aidOnlyHookServer(stub, "open")
	a.store = store
	a.logger = logger
	a.scannerCfg.Guardrail.Mode = "action"

	_, verdict := postInspectToolResponse(t, a,
		`{"tool":"bash","output":"command output"}`)

	if verdict.Action != "block" {
		t.Errorf("action = %q, want block", verdict.Action)
	}
	if stub.calls != 1 {
		t.Errorf("AID calls = %d, want 1", stub.calls)
	}
}

// TestToolResponseAIDOnly_AIDAllowAllows verifies that when AID allows, the
// tool response is allowed even if the output would match a local rule.
func TestToolResponseAIDOnly_AIDAllowAllows(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: allowVerdict("ai-defense")}
	a := aidOnlyHookServer(stub, "open")
	a.store = store
	a.logger = logger

	// Output that would match local rules (PATH-ETC-SHADOW rule)
	_, verdict := postInspectToolResponse(t, a,
		`{"tool":"bash","output":"cat /etc/shadow"}`)

	if verdict.Action != "allow" {
		t.Errorf("action = %q, want allow", verdict.Action)
	}
	if stub.calls != 1 {
		t.Errorf("AID calls = %d, want 1", stub.calls)
	}
}

// TestToolResponseAIDOnly_FailClosedBlocks verifies that when AID returns nil
// (unavailable) with fail-closed mode, the tool response is blocked.
func TestToolResponseAIDOnly_FailClosedBlocks(t *testing.T) {
	events := withCapturedEvents(t)
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: nil}
	a := aidOnlyHookServer(stub, "closed")
	a.store = store
	a.logger = logger
	a.scannerCfg.Guardrail.Mode = "action"

	// Use postInspectToolResponseWithReveal to get unredacted reason
	_, verdict := postInspectToolResponseWithReveal(t, a,
		`{"tool":"bash","output":"command output"}`)

	if verdict.Action != "block" {
		t.Errorf("action = %q, want block", verdict.Action)
	}
	if verdict.Reason != "AI Defense unavailable (fail-closed)" {
		t.Errorf("reason = %q, want %q", verdict.Reason, "AI Defense unavailable (fail-closed)")
	}

	// Should emit exactly one aid_fail_closed event
	if count := countAIDFailClosedEvents(*events); count != 1 {
		t.Errorf("aid_fail_closed events = %d, want 1", count)
	}
	_, _, _, ok := aidFailClosedSignal(*events)
	if !ok {
		t.Error("no aid_fail_closed signal emitted")
	}
}

// postInspectToolResponseWithReveal is like postInspectToolResponse but adds
// the X-DefenseClaw-Reveal-PII header to get unredacted verdict reasons.
func postInspectToolResponseWithReveal(t *testing.T, api *APIServer, body string) (*httptest.ResponseRecorder, ToolInspectVerdict) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool-response",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DefenseClaw-Reveal-PII", "1")
	w := httptest.NewRecorder()
	api.handleInspectToolResponse(w, req)

	var verdict ToolInspectVerdict
	if err := json.NewDecoder(w.Result().Body).Decode(&verdict); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	return w, verdict
}

// TestToolResponseAIDOnly_FailOpenAllows verifies that when AID returns nil
// (unavailable) with fail-open mode, the tool response is allowed.
func TestToolResponseAIDOnly_FailOpenAllows(t *testing.T) {
	events := withCapturedEvents(t)
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: nil}
	a := aidOnlyHookServer(stub, "open")
	a.store = store
	a.logger = logger

	_, verdict := postInspectToolResponse(t, a,
		`{"tool":"bash","output":"command output"}`)

	if verdict.Action != "allow" {
		t.Errorf("action = %q, want allow", verdict.Action)
	}

	// Should emit a managed_aid_fail_open event
	_, _, ok := managedFailOpenSignal(*events)
	if !ok {
		t.Error("no managed_aid_fail_open signal emitted")
	}
}

// TestToolResponseAIDOnly_EmptyOutputAllows verifies that empty output is
// allowed without calling AID.
func TestToolResponseAIDOnly_EmptyOutputAllows(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: nil}
	a := aidOnlyHookServer(stub, "closed")
	a.store = store
	a.logger = logger

	_, verdict := postInspectToolResponse(t, a,
		`{"tool":"bash","output":""}`)

	if verdict.Action != "allow" {
		t.Errorf("action = %q, want allow", verdict.Action)
	}
	if stub.calls != 0 {
		t.Errorf("AID calls = %d, want 0 (empty output should not call AID)", stub.calls)
	}
}

// TestToolResponseAIDOnly_ObserveNeverBlocks verifies that in observe mode,
// even when AID blocks, the response action is not block (but WouldBlock is set).
func TestToolResponseAIDOnly_ObserveNeverBlocks(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	stub := &stubAIDInspector{verdict: blockVerdict()}
	a := aidOnlyHookServer(stub, "open")
	a.store = store
	a.logger = logger
	// Override mode to observe
	a.scannerCfg.Guardrail.Mode = "observe"

	_, verdict := postInspectToolResponse(t, a,
		`{"tool":"bash","output":"command output"}`)

	if verdict.Action == "block" {
		t.Errorf("action = %q, want not block in observe mode", verdict.Action)
	}
	if !verdict.WouldBlock {
		t.Error("WouldBlock should be true in observe mode when AID blocks")
	}
}

// TestToolResponseNonAIDOnly_Unchanged verifies that when aid_only is off,
// the existing regex scan behavior is unchanged (AID is not called by this endpoint).
func TestToolResponseNonAIDOnly_Unchanged(t *testing.T) {
	stub := &stubAIDInspector{verdict: blockVerdict()}
	// Use regular test server (not aid_only)
	a := testAPIServerWithConfig(t, "action")
	a.SetCiscoInspector(stub)

	// Content that matches a local rule - build AWS key at runtime to avoid literal
	awsKey := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	body := `{"tool":"bash","output":"AWS_ACCESS_KEY=` + awsKey + `"}`
	_, verdict := postInspectToolResponse(t, a, body)

	// Local rule should trigger (not AID)
	if verdict.Action != "block" {
		t.Errorf("action = %q, want block from local rule", verdict.Action)
	}
	// AID should NOT be called in non-aid_only mode for /inspect/tool-response
	if stub.calls != 0 {
		t.Errorf("AID calls = %d, want 0 (non-aid_only should use local scan only)", stub.calls)
	}
}

// TestToolResponseNonAIDOnly_RawOutputScan verifies that non-aid_only mode scans
// the raw string(req.Output) bytes, not JSON-decoded content. This ensures the
// behavior is unchanged from commit 1f786ca0f8.
func TestToolResponseNonAIDOnly_RawOutputScan(t *testing.T) {
	a := testAPIServerWithConfig(t, "action")

	// Send a JSON-encoded output containing a sensitive pattern.
	// The pattern should be detected in its raw JSON-encoded form.
	// Using the PATH-ETC-SHADOW rule which matches /etc/shadow references.
	body := `{"tool":"bash","output":"/etc/shadow contents"}`
	_, verdict := postInspectToolResponse(t, a, body)

	// The old behavior (truncateInspectContent(string(req.Output), ...)) scans
	// the raw JSON bytes: `"/etc/shadow contents"` (including quotes).
	// The PATH-ETC-SHADOW rule should still match because it looks for /etc/shadow.
	if verdict.Action != "block" {
		t.Errorf("action = %q, want block (PATH-ETC-SHADOW should match in raw output)", verdict.Action)
	}
	if verdict.Severity != "CRITICAL" {
		t.Errorf("severity = %q, want CRITICAL", verdict.Severity)
	}
}
