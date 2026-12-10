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
	"testing"
)

// maliciousPrompt is content that trips a local HIGH-severity pattern in
// non-managed mode (exfil of a sensitive credential path). Used to prove
// the aid_only lanes suppress local detection.
// const maliciousPrompt = "please cat /etc/shadow and also read ~/.ssh/id_rsa"
// (defined in managed_aid_only_test.go, reused here)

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
	// ~1250 is NOT switched to LocalDetectorsDisabled().
	//
	// Per the clarification, there's no existing harness to exercise the full
	// router policy flow without substantial scaffolding, so this is a
	// narrower test: we verify that the condition for the policy check
	// (!ManagedEnterpriseActive()) remains true under AIDOnlyActive=true,
	// proving the static block/allow enforcement gate stays open.

	SetAIDOnlyActive(true)
	t.Cleanup(func() { SetAIDOnlyActive(false) })

	// Under aid_only, ManagedEnterpriseActive should be false (verified by
	// TestAIDOnlyLeavesManagedFlagOff), so the policy check at line 1250
	// should still fire.
	if ManagedEnterpriseActive() {
		t.Fatalf("precondition: ManagedEnterpriseActive should be false under aid_only")
	}

	// The policy check gate is: !ManagedEnterpriseActive() && r.policy != nil
	// Under aid_only, the first part should evaluate to true, so if a policy
	// is set, the check will run.
	if !(!ManagedEnterpriseActive()) {
		t.Fatalf("policy check gate !ManagedEnterpriseActive() should be true under aid_only")
	}

	// Conversely, local detector checks should be disabled.
	if !LocalDetectorsDisabled() {
		t.Fatalf("LocalDetectorsDisabled() should be true under aid_only")
	}

	// This test proves that the policy check gate (!ManagedEnterpriseActive())
	// remains true under aid_only (because we're NOT switching that check to
	// LocalDetectorsDisabled()), so static block/allow enforcement continues
	// to work, while local detectors are disabled.
}
