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
	"encoding/json"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enforce"
)

func TestAIDOnlyInertDetectionPrimitives(t *testing.T) {
	SetAIDOnlyActive(true)
	t.Cleanup(func() { SetAIDOnlyActive(false) })

	// All local detectors must be inert under aid_only.
	if f := ScanAllRules(maliciousPrompt, "shell"); f != nil {
		t.Fatalf("ScanAllRules should be inert in aid_only, got %d findings", len(f))
	}
	if f := ScanAllRulesForConnector("codex", maliciousPrompt, "shell"); f != nil {
		t.Fatalf("ScanAllRulesForConnector should be inert in aid_only, got %d findings", len(f))
	}
	v := scanLocalPatterns("prompt", maliciousPrompt)
	if v == nil || v.Action != "allow" || v.Severity != "NONE" {
		t.Fatalf("scanLocalPatterns should return allow/NONE in aid_only, got %+v", v)
	}
	if s := triagePatterns("prompt", maliciousPrompt); s != nil {
		t.Fatalf("triagePatterns should be inert in aid_only, got %d signals", len(s))
	}
}

func TestAIDOnlyLeavesManagedFlagOff(t *testing.T) {
	// AID-only mode must not affect the managed flag (redaction/inventory
	// stay on).
	SetAIDOnlyActive(true)
	t.Cleanup(func() { SetAIDOnlyActive(false) })

	if ManagedEnterpriseActive() {
		t.Fatalf("AIDOnlyActive should not affect ManagedEnterpriseActive, got true")
	}
}

func TestAIDOnlyRouterStaticBlockStillEnforced(t *testing.T) {
	// Under aid_only, the router's static block/allow + MCP-server policy
	// checks must remain active. This test proves the router policy check at
	// ~1250 is NOT switched to LocalDetectorsDisabled() by driving a real
	// tool_call for a statically blocked tool and asserting the block outcome.

	SetAIDOnlyActive(true)
	t.Cleanup(func() { SetAIDOnlyActive(false) })

	store, logger := testStoreAndLogger(t)
	r := NewEventRouter(nil, store, logger, false, nil)

	// Block "dangerous_tool" via the policy engine.
	pe := enforce.NewPolicyEngine(store)
	if err := pe.BlockToolForConnector("dangerous_tool", "", "global"); err != nil {
		t.Fatalf("BlockToolForConnector: %v", err)
	}

	// Drive a tool_call for the blocked tool.
	payload, _ := json.Marshal(ToolCallPayload{
		Tool:   "dangerous_tool",
		Args:   json.RawMessage(`{"arg":"value"}`),
		Status: "running",
	})
	r.Route(EventFrame{Type: "event", Event: "tool_call", Payload: payload})

	// Assert the block was enforced.
	if !hasAction(t, store, "gateway-tool-call-blocked") {
		t.Error("expected gateway-tool-call-blocked event for statically blocked tool under aid_only")
	}

	// Control case: a non-blocked tool should not be blocked.
	store2, logger2 := testStoreAndLogger(t)
	r2 := NewEventRouter(nil, store2, logger2, false, nil)
	// No block rule for "safe_tool".
	payload2, _ := json.Marshal(ToolCallPayload{
		Tool:   "safe_tool",
		Args:   json.RawMessage(`{"arg":"value"}`),
		Status: "running",
	})
	r2.Route(EventFrame{Type: "event", Event: "tool_call", Payload: payload2})

	if hasAction(t, store2, "gateway-tool-call-blocked") {
		t.Error("non-blocked tool was incorrectly blocked under aid_only")
	}
}
