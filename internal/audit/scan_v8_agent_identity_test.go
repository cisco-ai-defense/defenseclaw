// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

func TestScanV8AgentIdentityID(t *testing.T) {
	for value, want := range map[string]bool{
		"agt-0123456789abcdef":  true,
		" agt-0123456789abcdef": true,
		"agt-0123456789ABCDEF":  false,
		"agt-0123":              false,
		"ais-0123456789abcdef":  false,
		"":                      false,
	} {
		if got := scanV8AgentIdentityID(value).IsPresent(); got != want {
			t.Errorf("scanV8AgentIdentityID(%q) present=%v want %v", value, got, want)
		}
	}
}

func TestScanRecordsCarryTheAgentIdentity(t *testing.T) {
	logger := newTestLogger(t)
	runtime := newTestRuntimeV8Emitter(t, logger.store, router.AdmissionOrdinary)
	logger.SetRuntimeV8Emitter(runtime)
	result := &scanner.ScanResult{
		Scanner: "agent-identity-scanner", Target: "claudecode:PreToolUse", TargetType: "tool_call",
		Timestamp: time.Now().UTC(),
		Findings: []scanner.Finding{{
			ID: "RULE-1", Severity: scanner.SeverityHigh, Title: "t", Description: "d", Scanner: "agent-identity-scanner",
		}},
	}
	if err := logger.LogScanWithCorrelation(t.Context(), result, "alert", ScanCorrelation{
		Connector: "claudecode", EvaluationID: "agent-identity-evaluation", AgentIdentityID: "agt-0123456789abcdef",
	}); err != nil {
		t.Fatalf("log scan: %v", err)
	}
	_, records := runtime.snapshot()
	if len(records) != 2 {
		t.Fatalf("records=%d, want a finding and a summary", len(records))
	}
	for index, record := range records {
		if got := securityActionBody(t, record)["defenseclaw.agent.identity.id"]; got != "agt-0123456789abcdef" {
			t.Fatalf("record %d agent identity=%v", index, got)
		}
	}
}
