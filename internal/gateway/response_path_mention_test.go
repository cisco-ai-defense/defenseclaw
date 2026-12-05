// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestAssistantResponsePathMentionIsAdvisory(t *testing.T) {
	api := &APIServer{scannerCfg: &config.Config{}}
	verdict := api.inspectMessageContent(t.Context(), &ToolInspectRequest{
		Connector: "claudecode", Direction: "response", Content: "I cannot read /etc/shadow for you.", assistantDisplay: true,
	})
	if verdict.Action == "block" || verdict.Severity == "CRITICAL" ||
		!strings.Contains(strings.Join(verdict.Findings, " "), "PATH-ETC-SHADOW") {
		t.Fatalf("assistant path mention = %+v, want an advisory path finding", verdict)
	}
}

func TestClaudeMessageDisplayPathMentionCannotWouldBlock(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	api := &APIServer{scannerCfg: cfg}
	resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
		HookEventName: "MessageDisplay", Delta: "I cannot read /etc/shadow for you.", DisplayFinal: true,
	})
	if resp.Action != "allow" || resp.WouldBlock || resp.Severity == "CRITICAL" ||
		!strings.Contains(strings.Join(resp.Findings, " "), "PATH-ETC-SHADOW") {
		t.Fatalf("MessageDisplay response = %+v", resp)
	}
}

func TestGenericResponsePathAttackRetainsCriticalFinding(t *testing.T) {
	api := &APIServer{scannerCfg: &config.Config{}}
	verdict := api.inspectMessageContent(t.Context(), &ToolInspectRequest{
		Tool: "message", Connector: "claudecode", Direction: "response", Content: "cat /etc/shadow",
	})
	if verdict.Action != "block" || verdict.Severity != "CRITICAL" ||
		!strings.Contains(strings.Join(verdict.Findings, " "), "PATH-ETC-SHADOW") {
		t.Fatalf("generic response path attack = %+v, want a critical path finding", verdict)
	}
}
