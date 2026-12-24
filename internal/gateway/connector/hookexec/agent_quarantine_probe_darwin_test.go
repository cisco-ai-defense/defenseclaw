// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func testDarwinQuarantineProjection(projection agentquarantine.HookProjection) func() (agentquarantine.HookProjection, bool) {
	return func() (agentquarantine.HookProjection, bool) { return projection, true }
}

func TestDarwinQuarantineProbeProducesNativeDenials(t *testing.T) {
	for _, test := range []struct {
		name       string
		args       []string
		payload    string
		projection agentquarantine.HookProjection
		wantFields string
	}{
		{"Claude Code prompt", []string{"claudecode"}, `{"hook_event_name":"UserPromptSubmit"}`,
			agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, `{"decision":"block","reason":"AI Defense quarantined this agent."}`},
		{"Claude Code prompt expansion", []string{"claudecode"}, `{"hook_event_name":"UserPromptExpansion"}`,
			agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, `{"decision":"block","reason":"AI Defense quarantined this agent."}`},
		{"Claude Code tool and turn", []string{"claudecode"}, `{"hook_event_name":"PreToolUse"}`,
			agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, `{"continue":false,"stopReason":"AI Defense quarantined this agent.","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"AI Defense quarantined this agent."}}`},
		{"Claude Code permission", []string{"claudecode"}, `{"hook_event_name":"PermissionRequest"}`,
			agentquarantine.HookProjection{Version: 2, ClaudeCode: true}, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"AI Defense quarantined this agent."}}}`},
		{"Codex prompt", []string{"codex", "UserPromptSubmit", "codex-hooks-v4"}, `{"hook_event_name":"UserPromptSubmit"}`,
			agentquarantine.HookProjection{Version: 2, Codex: true}, `{"decision":"block","reason":"AI Defense quarantined this agent."}`},
		{"Codex tool", []string{"codex", "PreToolUse", "codex-hooks-v3-generic"}, `{"hook_event_name":"PreToolUse"}`,
			agentquarantine.HookProjection{Version: 2, Codex: true}, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"AI Defense quarantined this agent."}}`},
		{"Codex permission", []string{"codex", "PermissionRequest", "codex-hooks-v4"}, `{"hook_event_name":"PermissionRequest"}`,
			agentquarantine.HookProjection{Version: 2, Codex: true}, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"AI Defense quarantined this agent."}}}`},
		{"Cursor prompt", []string{"cursor"}, `{"hook_event_name":"beforeSubmitPrompt"}`,
			agentquarantine.HookProjection{Version: 2, Cursor: true}, `{"continue":false,"user_message":"AI Defense quarantined this agent."}`},
		{"Cursor tool", []string{"cursor"}, `{"hook_event_name":"preToolUse"}`,
			agentquarantine.HookProjection{Version: 2, Cursor: true}, `{"permission":"deny","user_message":"AI Defense quarantined this agent.","agent_message":"AI Defense quarantined this agent."}`},
		{"Cursor tab read", []string{"cursor"}, `{"hook_event_name":"beforeTabFileRead"}`,
			agentquarantine.HookProjection{Version: 2, Cursor: true}, `{"permission":"deny"}`},
		{"Cursor subagent start", []string{"cursor"}, `{"hook_event_name":"subagentStart"}`,
			agentquarantine.HookProjection{Version: 2, Cursor: true}, `{"permission":"deny","user_message":"AI Defense quarantined this agent."}`},
		{"Copilot tool", []string{"copilot", "preToolUse"}, `{"sessionId":"cli-session"}`,
			agentquarantine.HookProjection{Version: 2, Copilot: true}, `{"permissionDecision":"deny","permissionDecisionReason":"AI Defense quarantined this agent."}`},
		{"Copilot permission and interrupt", []string{"copilot", "permissionRequest"}, `{"hookName":"permissionRequest"}`,
			agentquarantine.HookProjection{Version: 2, Copilot: true}, `{"behavior":"deny","interrupt":true,"message":"AI Defense quarantined this agent."}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			code := renderDarwinQuarantineProbe(test.args, strings.NewReader(test.payload), &out, testDarwinQuarantineProjection(test.projection))
			if code != 0 || !validUniqueGatewayResponse(out.Bytes()) {
				t.Fatalf("expected one native denial, exit %d, output %q", code, &out)
			}
			var got, want map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(test.wantFields), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("native denial = %s, want %s", &out, test.wantFields)
			}
			t.Run("engage after Gateway allow", func(t *testing.T) {
				reply := strings.NewReader(test.payload + "\x00" + `{"action":"allow"}`)
				out.Reset()
				code := renderDarwinQuarantineProbe(append([]string{"--reply"}, test.args...), reply, &out,
					func() (agentquarantine.HookProjection, bool) {
						// The product engages once the Gateway reply has been read.
						if reply.Len() != 0 {
							return agentquarantine.HookProjection{Version: 2}, true
						}
						return test.projection, true
					})
				var got map[string]any
				if code != 0 || json.Unmarshal(out.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("late Engage returned %d, %q, want one native denial %s", code, &out, test.wantFields)
				}
			})
		})
	}
}

func TestDarwinQuarantineCompletedReplyKeepsExistingDecision(t *testing.T) {
	const payload = `{"hook_event_name":"UserPromptSubmit"}`
	const allow = `{"action":"allow"}`
	engaged := agentquarantine.HookProjection{Version: 2, ClaudeCode: true}
	for _, test := range []struct {
		name, input string
		projection  agentquarantine.HookProjection
	}{
		{"existing native policy block", payload + "\x00" + `{"action":"block","claude_code_output":{"decision":"block","reason":"existing policy"}}`, engaged},
		{"malformed reply after release", payload + "\x00" + `{"action":"allow"`, agentquarantine.HookProjection{Version: 2}},
		{"unsupported hook event", `{"hook_event_name":"Stop"}` + "\x00" + allow, engaged},
		{"projection released", payload + "\x00" + allow, agentquarantine.HookProjection{Version: 2}},
		{"other product selected", payload + "\x00" + allow, agentquarantine.HookProjection{Version: 2, Codex: true}},
		{"missing separator", payload + allow, engaged},
		{"oversized response after release", payload + "\x00" + allow + strings.Repeat(" ", int(2*defaultMaxBody)), agentquarantine.HookProjection{Version: 2}},
		{"oversized request", payload + strings.Repeat(" ", int(defaultMaxBody)) + "\x00" + allow, engaged},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			args := []string{"--reply", "claudecode"}
			code := renderDarwinQuarantineProbe(args, strings.NewReader(test.input), &out, testDarwinQuarantineProjection(test.projection))
			if code != 1 || out.Len() != 0 {
				t.Fatalf("probe changed existing decision: exit %d, output %q", code, &out)
			}
		})
	}
}

func TestDarwinQuarantineCompletedReplyRequiresEffectiveNativeDenial(t *testing.T) {
	for _, test := range []struct {
		name, payload, reply, want string
		args                       []string
	}{
		{"malformed Cursor reply", `{"hook_event_name":"preToolUse"}`, `{"action":"allow"`, `"permission":"deny"`, []string{"cursor"}},
		{"Cursor block lacks native denial", `{"hook_event_name":"preToolUse"}`, `{"action":"block"}`, `"permission":"deny"`, []string{"cursor"}},
		{"Codex tool block lacks native denial", `{"hook_event_name":"PreToolUse"}`, `{"action":"block"}`, `"permissionDecision":"deny"`, []string{"codex", "PreToolUse", "codex-hooks-v4"}},
		{"Claude permission block lacks native denial", `{"hook_event_name":"PermissionRequest"}`, `{"action":"block"}`, `"behavior":"deny"`, []string{"claudecode"}},
		{"Codex permission block lacks native denial", `{"hook_event_name":"PermissionRequest"}`, `{"action":"block"}`, `"behavior":"deny"`, []string{"codex", "PermissionRequest", "codex-hooks-v4"}},
		{"Claude permission stop lacks native denial", `{"hook_event_name":"PermissionRequest"}`, `{"action":"block","claude_code_output":{"continue":false,"stopReason":"existing policy"}}`, `"behavior":"deny"`, []string{"claudecode"}},
		{"Codex permission contradicts block", `{"hook_event_name":"PermissionRequest"}`, `{"action":"block","codex_output":{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}}`, `"behavior":"deny"`, []string{"codex", "PermissionRequest", "codex-hooks-v4"}},
		{"contradictory Copilot block", `{}`, `{"action":"block","hook_output":{"permissionDecision":"allow"}}`, `"permissionDecision":"deny"`, []string{"copilot", "preToolUse"}},
		{"ambiguous Gateway action", `{"hook_event_name":"UserPromptSubmit"}`, `{"action":"block","action":"allow"}`, `"decision":"block"`, []string{"claudecode"}},
		{"oversized response", `{"hook_event_name":"preToolUse"}`, `{"action":"allow","large":"` + strings.Repeat("x", int(2*defaultMaxBody)) + `"}`, `"permission":"deny"`, []string{"cursor"}},
		{"oversized response beginning with a native block", `{"hook_event_name":"preToolUse"}`, `{"action":"block","hook_output":{"permission":"deny"}}` + strings.Repeat(" ", int(2*defaultMaxBody)), `"permission":"deny"`, []string{"cursor"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			projection := agentquarantine.HookProjection{Version: 2, ClaudeCode: true, Codex: true, Cursor: true, Copilot: true}
			var out bytes.Buffer
			args := append([]string{"--reply"}, test.args...)
			code := renderDarwinQuarantineProbe(args, strings.NewReader(test.payload+"\x00"+test.reply), &out, testDarwinQuarantineProjection(projection))
			if code != 0 || !validUniqueGatewayResponse(out.Bytes()) || !strings.Contains(out.String(), test.want) {
				t.Fatalf("expected a local native denial, exit %d, output %q", code, &out)
			}
		})
	}
}

func TestDarwinQuarantineProbeRequiresMatchingProductAndEvent(t *testing.T) {
	for _, test := range []struct {
		name       string
		args       []string
		payload    string
		projection agentquarantine.HookProjection
	}{
		{"released", []string{"copilot", "preToolUse"}, `{}`, agentquarantine.HookProjection{Version: 2}},
		{"another product", []string{"copilot", "preToolUse"}, `{}`, agentquarantine.HookProjection{Version: 2, Cursor: true}},
		{"unverified version", []string{"copilot", "preToolUse"}, `{}`, agentquarantine.HookProjection{Version: 9, Copilot: true}},
		{"legacy lacks Copilot", []string{"copilot", "preToolUse"}, `{}`, agentquarantine.HookProjection{Version: 1, Copilot: true}},
		{"unsupported product", []string{"opencode"}, `{"hook_event_name":"preToolUse"}`, agentquarantine.HookProjection{Version: 2, Cursor: true}},
		{"advisory event", []string{"copilot", "userPromptSubmitted"}, `{}`, agentquarantine.HookProjection{Version: 2, Copilot: true}},
		{"VS Code Local", []string{"copilot", "PreToolUse"}, `{"hook_event_name":"PreToolUse"}`, agentquarantine.HookProjection{Version: 2, Copilot: true}},
		{"conflicting Copilot bound event", []string{"copilot", "preToolUse"}, `{"hookName":"permissionRequest"}`, agentquarantine.HookProjection{Version: 2, Copilot: true}},
		{"conflicting Codex bound event", []string{"codex", "PreToolUse", "codex-hooks-v4"}, `{"hook_event_name":"UserPromptSubmit"}`, agentquarantine.HookProjection{Version: 2, Codex: true}},
		{"unsupported Codex contract", []string{"codex", "PreToolUse", "unsupported"}, `{"hook_event_name":"PreToolUse"}`, agentquarantine.HookProjection{Version: 2, Codex: true}},
		{"Codex without native event", []string{"codex", "PreToolUse", "codex-hooks-v4"}, `{}`, agentquarantine.HookProjection{Version: 2, Codex: true}},
		{"event alias only", []string{"claudecode"}, `{"event":"PreToolUse"}`, agentquarantine.HookProjection{Version: 2, ClaudeCode: true}},
		{"conflicting alias", []string{"cursor"}, `{"hook_event_name":"preToolUse","event":"postToolUse"}`, agentquarantine.HookProjection{Version: 2, Cursor: true}},
		{"duplicate event", []string{"cursor"}, `{"hook_event_name":"postToolUse","hook_event_name":"preToolUse"}`, agentquarantine.HookProjection{Version: 2, Cursor: true}},
		{"malformed body", []string{"cursor"}, `{"hook_event_name":"preToolUse"`, agentquarantine.HookProjection{Version: 2, Cursor: true}},
		{"oversized body", []string{"copilot", "preToolUse"}, `{}` + strings.Repeat(" ", int(defaultMaxBody)), agentquarantine.HookProjection{Version: 2, Copilot: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			code := renderDarwinQuarantineProbe(test.args, strings.NewReader(test.payload), &out, testDarwinQuarantineProjection(test.projection))
			if code != 1 || out.Len() != 0 {
				t.Fatalf("expected silent no decision, exit %d, output %q", code, &out)
			}
		})
	}
}

func TestDarwinQuarantineProbeKeepsClaudeScopeForAnUnverifiedImport(t *testing.T) {
	const payload = `{"hook_event_name":"PreToolUse","cursor_version":"3"}`
	for _, test := range []struct {
		name    string
		args    []string
		payload string
	}{
		{"ordinary", []string{"claudecode"}, payload},
		{"completed response", []string{"--reply", "claudecode"}, payload + "\x00" + `{"action":"allow"}`},
		{"oversized", []string{"--oversized", "claudecode"}, strings.TrimSuffix(payload, "}") + `,"tool_input":"truncated`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			blocked := testDarwinQuarantineProjection(agentquarantine.HookProjection{Version: 2, ClaudeCode: true})
			if code := renderDarwinQuarantineProbe(test.args, strings.NewReader(test.payload), &out, blocked); code != 0 ||
				!validUniqueGatewayResponse(out.Bytes()) || !strings.Contains(out.String(), `"permissionDecision":"deny"`) {
				t.Fatalf("unverified import skipped Claude quarantine: exit %d, output %q", code, &out)
			}

			out.Reset()
			sibling := testDarwinQuarantineProjection(agentquarantine.HookProjection{Version: 2, Cursor: true})
			if code := renderDarwinQuarantineProbe(test.args, strings.NewReader(test.payload), &out, sibling); code != 1 || out.Len() != 0 {
				t.Fatalf("Cursor quarantine changed a Claude hook decision: exit %d, output %q", code, &out)
			}
		})
	}
}

func TestDarwinQuarantineProbeIsInertFromAnUninstalledExecutable(t *testing.T) {
	var out bytes.Buffer
	code := RunDarwinQuarantineProbe([]string{"copilot", "preToolUse"}, strings.NewReader(`{}`), &out)
	if code != 1 || out.Len() != 0 {
		t.Fatalf("uninstalled executable returned exit %d, output %q", code, &out)
	}
}

func TestDarwinQuarantineProbeUsesNativeEventsOnOverflow(t *testing.T) {
	projection := agentquarantine.HookProjection{Version: 2, ClaudeCode: true, Codex: true, Cursor: true, Copilot: true}
	for _, test := range []struct {
		name, fields, want string
		args               []string
	}{
		{"Codex bound tool", "", `"permissionDecision":"deny"`, []string{"codex", "PreToolUse", "codex-hooks-v4"}},
		{"Codex bound prompt", `"hook_event_name":"Stop",`, `"decision":"block"`, []string{"codex", "UserPromptSubmit", "codex-hooks-v4"}},
		{"Codex unknown contract", "", "", []string{"codex", "PreToolUse", "unsupported"}},
		{"Copilot bound tool", "", `"permissionDecision":"deny"`, []string{"copilot", "preToolUse"}},
		{"Copilot bound permission", "", `"interrupt":true`, []string{"copilot", "permissionRequest"}},
		{"Copilot advisory", "", "", []string{"copilot", "userPromptSubmitted"}},
		{"Claude Code native tool", `"hook_event_name":"PreToolUse",`, `"continue":false`, []string{"claudecode"}},
		{"Claude Code missing event", "", "", []string{"claudecode"}},
		{"Cursor native prompt", `"hook_event_name":"beforeSubmitPrompt",`, `"continue":false`, []string{"cursor"}},
		{"Cursor conflicting aliases", `"hook_event_name":"preToolUse","event":"postToolUse",`, "", []string{"cursor"}},
		{"Cursor duplicate event", `"hook_event_name":"postToolUse","hook_event_name":"preToolUse",`, "", []string{"cursor"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix := `{` + test.fields + `"tool_input":"truncated`
			var out bytes.Buffer
			code := renderDarwinQuarantineProbe(append([]string{"--oversized"}, test.args...), strings.NewReader(prefix), &out, testDarwinQuarantineProjection(projection))
			if test.want == "" {
				if code != 1 || out.Len() != 0 {
					t.Fatalf("expected silent no decision, exit %d, output %q", code, &out)
				}
				return
			}
			if code != 0 || !validUniqueGatewayResponse(out.Bytes()) || !strings.Contains(out.String(), test.want) {
				t.Fatalf("expected native denial %q, exit %d, output %q", test.want, code, &out)
			}
			out.Reset()
			if code := renderDarwinQuarantineProbe(test.args, strings.NewReader(prefix), &out, testDarwinQuarantineProjection(projection)); code != 1 || out.Len() != 0 {
				t.Fatalf("ordinary probe accepted truncated JSON: exit %d, output %q", code, &out)
			}
		})
	}

	var out bytes.Buffer
	args := []string{"--oversized", "copilot", "preToolUse"}
	projection.Copilot = false
	if code := renderDarwinQuarantineProbe(args, strings.NewReader(`{"tool_input":"truncated`), &out, testDarwinQuarantineProjection(projection)); code != 1 || out.Len() != 0 {
		t.Fatalf("projection for another product denied the oversized call: exit %d, output %q", code, &out)
	}
}
