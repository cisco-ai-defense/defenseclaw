// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestCopilotPromptAllowExplainsUnstoppableBlockInAudit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	store, logger := testStoreAndLogger(t)
	api := &APIServer{scannerCfg: cfg, store: store, logger: logger}
	req := agentHookRequest{ConnectorName: "copilot", HookEventName: "userPromptSubmitted", Content: awsSecretEnv()}
	resp := api.evaluateAgentHook(t.Context(), req)
	if resp.Action != "allow" || resp.RawAction != "block" || !resp.WouldBlock ||
		!strings.Contains(hookSourceReason(resp), "cannot block prompt events") {
		t.Fatalf("prompt response = %+v", resp)
	}
	final := api.finalizeAgentHook(t.Context(), "copilot", req, resp, nil, []byte(`{}`), time.Millisecond, false, nil)
	if !final.AuditPersisted {
		t.Fatalf("prompt audit not persisted: %+v", final)
	}
	row := soleHookDecisionForTest(t, store)
	if reason, _ := row.Structured["reason"].(string); !strings.Contains(reason, "cannot block prompt events") {
		t.Fatalf("audit reason = %q, row = %+v", reason, row.Structured)
	}
}

func TestCopilotTransformedPromptBlockDoesNotSayAllowed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	api := &APIServer{scannerCfg: cfg}
	resp := api.evaluateAgentHook(t.Context(), agentHookRequest{
		ConnectorName: "copilot", HookEventName: "userPromptTransformed", Content: awsSecretEnv(),
	})
	if resp.Action != "block" || strings.Contains(hookSourceReason(resp), "prompt was allowed") {
		t.Fatalf("transformed prompt = %+v, want block without an allow claim", resp)
	}
}

func TestOpenCodePromptAllowExplainsUnstoppableBlockInAudit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "opencode"
	store, logger := testStoreAndLogger(t)
	api := &APIServer{scannerCfg: cfg, store: store, logger: logger}
	req := agentHookRequest{ConnectorName: "opencode", HookEventName: "session.prompt", Content: awsSecretEnv()}
	resp := api.evaluateAgentHook(t.Context(), req)
	if resp.Action != "allow" || resp.RawAction != "block" || !resp.WouldBlock ||
		!strings.Contains(hookSourceReason(resp), "cannot block prompt events") {
		t.Fatalf("OpenCode prompt response = %+v", resp)
	}
	final := api.finalizeAgentHook(t.Context(), "opencode", req, resp, nil, []byte(`{}`), time.Millisecond, false, nil)
	if !final.AuditPersisted {
		t.Fatalf("OpenCode prompt audit not persisted: %+v", final)
	}
	row := soleHookDecisionForTest(t, store)
	if reason, _ := row.Structured["reason"].(string); !strings.Contains(reason, "cannot block prompt events") {
		t.Fatalf("OpenCode audit reason = %q", reason)
	}
}
