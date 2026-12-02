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
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

func TestStrictJudgeUnavailableNamesRuleInHookOutput(t *testing.T) {
	down := &mockLLMProvider{err: errors.New("judge provider down")}
	a := escalationHookServerWith(t, down, "strict", func(c *config.Config) {
		c.Guardrail.DetectionStrategy = "judge_first"
		c.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{"codex": {}}
		c.Guardrail.Judge.HookConnectors = []string{"claudecode", "codex"}
	})
	const command = "ls -la"
	claude := escalationPreToolUseCtx(t, withHookJudgeFallbackNote(t.Context()), a, command)
	codex := a.evaluateCodexHook(withHookJudgeFallbackNote(t.Context()), codexHookRequest{
		HookEventName: "PreToolUse",
		SessionID:     "s-codex-judge-unavailable",
		CWD:           t.TempDir(),
		ToolName:      "Bash",
		ToolInput:     map[string]interface{}{"command": command},
	})
	for _, tc := range []struct {
		name, action string
		output       map[string]interface{}
	}{
		{"ClaudeCode", claude.Action, claude.ClaudeCodeOutput},
		{"Codex", codex.Action, codex.CodexOutput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason := hookDenyReason(t, tc.action, tc.output)
			for _, want := range []string{"JUDGE-UNAVAILABLE", "the LLM judge returned an error", "strict policy"} {
				if !strings.Contains(reason, want) {
					t.Errorf("deny reason = %q, missing %q", reason, want)
				}
			}
		})
	}
}

func TestJudgeUnavailableLookalikeHookOutputStillRedactsUserContent(t *testing.T) {
	redaction.SetAgentReasonRedactionDisabled(false)
	t.Cleanup(func() { redaction.SetAgentReasonRedactionDisabled(false) })
	const userContent = "private draft from the request"
	v := judgeNoVerdictFailClosedVerdict(judgeNoVerdictStrict, judgeFallbackError)
	reason := v.Reason + " " + userContent
	claude := claudeCodeResponseFor(claudeCodeHookRequest{HookEventName: "PreToolUse"},
		v.Action, v.Action, v.Severity, reason, v.Findings, "action", false)
	codex := codexResponseFor("PreToolUse", v.Action, v.Action, v.Severity, reason, v.Findings, "action", false)
	for _, output := range []map[string]interface{}{claude.ClaudeCodeOutput, codex.CodexOutput} {
		message := hookDenyReason(t, v.Action, output)
		if strings.Contains(message, userContent) || !strings.Contains(message, "<redacted") {
			t.Errorf("deny reason did not redact user content: %q", message)
		}
	}
}

func TestJudgeUnavailableHookOutputWithAnotherVerdictReason(t *testing.T) {
	const otherReason = "private tool context from the request"
	v := judgeNoVerdictFailClosedVerdict(judgeNoVerdictStrict, judgeFallbackError)
	reason := mergeWithJudgeVerdict(&ToolInspectVerdict{Reason: otherReason}, v).Reason
	claude := claudeCodeResponseFor(claudeCodeHookRequest{HookEventName: "PreToolUse"},
		v.Action, v.Action, v.Severity, reason, v.Findings, "action", false)
	codex := codexResponseFor("PreToolUse", v.Action, v.Action, v.Severity, reason, v.Findings, "action", false)
	for _, output := range []map[string]interface{}{claude.ClaudeCodeOutput, codex.CodexOutput} {
		message := hookDenyReason(t, v.Action, output)
		if !strings.Contains(message, "JUDGE-UNAVAILABLE: the LLM judge returned an error") ||
			strings.Contains(message, otherReason) {
			t.Errorf("deny reason = %q, want fixed outage explanation without the other reason", message)
		}
	}
}

func TestJudgeUnavailableHookOutputKeepsMatchedRule(t *testing.T) {
	const privateTitle = "private draft from the request"
	for _, tc := range []struct{ name, event, localAction, ruleID, heading string }{
		{"PreToolUse", "PreToolUse", guardrailActionBlock, "PATH-SSH-KEY", ""},
		{"UserPromptSubmit", "UserPromptSubmit", guardrailActionAlert, "FIXTURE-RULE", ""},
		{"detection-only", "PreToolUse", guardrailActionAlert, "FIXTURE-INDICATOR", "detection-only: tool-call patterns alone cannot block; "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := judgeNoVerdictFailClosedVerdict(judgeNoVerdictStrict, judgeFallbackError)
			local := &ToolInspectVerdict{
				Action: tc.localAction,
				Reason: tc.heading + "matched: " + tc.ruleID + ":" + privateTitle,
			}
			verdict := mergeWithJudgeVerdict(local, v)
			if verdict.Action != guardrailActionBlock {
				t.Fatalf("merged action = %q, want block", verdict.Action)
			}
			claude := claudeCodeResponseFor(claudeCodeHookRequest{HookEventName: tc.event},
				verdict.Action, verdict.Action, verdict.Severity, verdict.Reason, verdict.Findings, "action", false)
			codex := codexResponseFor(tc.event,
				verdict.Action, verdict.Action, verdict.Severity, verdict.Reason, verdict.Findings, "action", false)
			for name, output := range map[string]map[string]interface{}{
				"Claude Code": claude.ClaudeCodeOutput, "Codex": codex.CodexOutput,
			} {
				message, _ := output["reason"].(string)
				if tc.event == "PreToolUse" {
					message = hookDenyReason(t, verdict.Action, output)
				} else if output["decision"] != "block" {
					t.Errorf("%s hook output = %v, want native block", name, output)
				}
				if !strings.Contains(message, tc.ruleID) ||
					!strings.Contains(message, "JUDGE-UNAVAILABLE") || strings.Contains(message, privateTitle) {
					t.Errorf("%s deny reason = %q, want both rules without the untrusted title", name, message)
				}
			}
		})
	}
}

func TestJudgeUnavailableHookOutputIgnoresLabelsInsideOtherReasons(t *testing.T) {
	unrelatedID := "s" + "k-" + strings.Repeat("fixture", 5)
	v := judgeNoVerdictFailClosedVerdict(judgeNoVerdictStrict, judgeFallbackError)
	local := &ToolInspectVerdict{Reason: "other verdict; matched: " + unrelatedID + ": local note"}
	verdict := mergeWithJudgeVerdict(local, v)
	resp := codexResponseFor("PreToolUse", verdict.Action, verdict.Action, verdict.Severity,
		verdict.Reason, verdict.Findings, "action", false)
	message := hookDenyReason(t, resp.Action, resp.CodexOutput)
	if strings.Contains(message, unrelatedID) {
		t.Fatal("deny reason included a label from an unrelated reason")
	}
	if !strings.Contains(message, "JUDGE-UNAVAILABLE") {
		t.Errorf("deny reason = %q, want the fixed outage", message)
	}
}

func hookDenyReason(t *testing.T, action string, output map[string]interface{}) string {
	t.Helper()
	hook, ok := output["hookSpecificOutput"].(map[string]interface{})
	if action != "block" || !ok || hook["permissionDecision"] != "deny" {
		t.Fatalf("action = %q, hook output = %v, want native deny", action, output)
	}
	reason, _ := hook["permissionDecisionReason"].(string)
	return reason
}
