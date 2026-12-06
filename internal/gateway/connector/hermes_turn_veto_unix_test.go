// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Hermes 0.22.6 and later end the whole turn when a pre_llm_call hook prints
// a block directive. The per-user Hermes shell hook blocks tool calls only,
// as the native hook does (hermesToolCallEvent): with the gateway down in
// fail mode closed, a pre_llm_call (in Hermes' own spacing or compact) and
// every other named event print no directive, while a tool call, an input
// whose first field does not name its event, and an unknown event block.
func TestPerUserHermesHookBlocksOnlyToolCallsWhileTheGatewayIsDown(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	dir := t.TempDir()
	hookDir := filepath.Join(dir, "hooks")
	opts := SetupOpts{
		DataDir:       filepath.Join(dir, "dc"),
		APIAddr:       refusingAPIAddr(t),
		APIToken:      "tok-test",
		GuardrailMode: "action",
		WorkspaceDir:  dir,
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, NewHermesConnector()); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	script := filepath.Join(hookDir, "hermes-hook.sh")
	for _, tc := range []struct {
		name, stdin string
		block       bool
	}{
		{"pre_llm_call", `{"hook_event_name": "pre_llm_call", "tool_name": null, "tool_input": null, "session_id": "s1", "cwd": "/tmp", "profile": "default", "extra": {"user_message": "hello"}}`, false},
		{"pre_llm_call compact", `{"hook_event_name":"pre_llm_call","session_id":"s1","extra":{"user_message":"hello"}}`, false},
		{"post_llm_call", `{"hook_event_name": "post_llm_call", "session_id": "s1", "extra": {}}`, false},
		{"pre_verify", `{"hook_event_name": "pre_verify", "session_id": "s1", "extra": {}}`, false},
		{"pre_tool_call", `{"hook_event_name": "pre_tool_call", "tool_name": "terminal", "tool_input": {"command": "echo ok"}, "session_id": "s1", "extra": {}}`, true},
		{"pre_tool_call compact", `{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"echo ok"}}`, true},
		{"event not the first field", `{"tool_name":"terminal","hook_event_name":"pre_llm_call","tool_input":{"command":"echo ok"}}`, true},
		{"no event", `{"tool_name":"terminal","tool_input":{"command":"echo ok"}}`, true},
		{"unknown event", `{"hook_event_name":"PreToolUse","tool_name":"terminal"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, _ := runPerUserHook(t, script, tc.stdin)
			if got := strings.Contains(out, `"action":"block"`); got != tc.block {
				t.Fatalf("block directive = %v, want %v\nstdout %q\nstderr %q", got, tc.block, out, errOut)
			}
			if !tc.block && strings.TrimSpace(out) != "" {
				t.Fatalf("stdout = %q, want none for an event that cannot block", out)
			}
		})
	}
}

// A hook whose DefenseClaw home is disabled exits before it reads its input.
// In fail mode closed it still blocks a tool call there, and reads the first
// bytes of the input so a pre_llm_call does not end the turn.
func TestPerUserHermesHookHomeUnavailableBlocksOnlyToolCalls(t *testing.T) {
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	retired := filepath.Join(home, "retired")
	if err := os.MkdirAll(retired, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(retired, ".disabled"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := SetupOpts{DataDir: home, APIAddr: "127.0.0.1:1", APIToken: "scoped-test-token", HookFailMode: "closed"}
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, NewHermesConnector()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stdin string
		block       bool
	}{
		{"pre_llm_call", `{"hook_event_name": "pre_llm_call", "session_id": "s1", "extra": {"user_message": "hello"}}`, false},
		{"pre_tool_call", `{"hook_event_name": "pre_tool_call", "tool_name": "terminal", "tool_input": {"command": "ls"}}`, true},
		{"no event", `{"tool_name":"terminal","tool_input":{"command":"ls"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", filepath.Join(hookDir, "hermes-hook.sh"))
			cmd.Stdin = strings.NewReader(tc.stdin)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home,
				"DEFENSECLAW_HOME=" + retired, "DEFENSECLAW_GATEWAY_AUTOSTART=0",
				// An inherited PAYLOAD does not name the event.
				`PAYLOAD={"hook_event_name": "pre_llm_call"}`}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("hook: %v\n%s", err, out)
			}
			if got := strings.Contains(string(out), `"action":"block"`); got != tc.block {
				t.Fatalf("block directive = %v, want %v: %q", got, tc.block, out)
			}
		})
	}
}

// A gateway block for an event that cannot block is recorded by the gateway
// and not printed: on Hermes 0.22.6 and later it would end the turn. A tool
// call keeps the block.
func TestPerUserHermesHookPrintsAGatewayBlockOnlyForToolCalls(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"block","reason":"policy","hook_output":{"decision":"block","reason":"policy"}}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	hookDir := filepath.Join(dir, "hooks")
	opts := SetupOpts{
		DataDir:       filepath.Join(dir, "dc"),
		APIAddr:       strings.TrimPrefix(srv.URL, "http://"),
		APIToken:      "tok-test",
		GuardrailMode: "action",
		WorkspaceDir:  dir,
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, NewHermesConnector()); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	script := filepath.Join(hookDir, "hermes-hook.sh")
	hookHome := t.TempDir()
	installNativeGatewayForHookTest(t, hookHome, hookDir)
	for _, tc := range []struct {
		name, stdin string
		block       bool
	}{
		{"pre_llm_call", `{"hook_event_name": "pre_llm_call", "session_id": "s1", "extra": {"user_message": "hello"}}`, false},
		{"pre_tool_call", `{"hook_event_name": "pre_tool_call", "tool_name": "terminal", "tool_input": {"command": "echo ok"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runPerUserHookIn(t, hookHome, nil, script, tc.stdin)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errOut)
			}
			if got := strings.Contains(out, `"block"`); got != tc.block {
				t.Fatalf("block = %v, want %v\nstdout %q\nstderr %q", got, tc.block, out, errOut)
			}
		})
	}
}

// The turn-veto scoping changes no tool-call outcome. With the gateway down,
// a per-user hook rendered closed or open and a standalone managed hook in
// either administrator mode answer a tool call and an invocation whose event
// cannot be read as before (each row passes on the earlier script too),
// while a pre_llm_call never prints a block directive.
func TestHermesHookToolCallOutageOutcomeIsUnchangedInEveryFailMode(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	const (
		tool    = `{"hook_event_name": "pre_tool_call", "tool_name": "terminal", "tool_input": {"command": "echo ok"}, "extra": {}}`
		noEvent = `{"tool_name":"terminal","tool_input":{"command":"echo ok"}}`
		prompt  = `{"hook_event_name": "pre_llm_call", "session_id": "s1", "extra": {"user_message": "hello"}}`
	)
	type row struct {
		name, stdin string
		block       bool
	}
	check := func(t *testing.T, run func(stdin string) string, rows []row) {
		t.Helper()
		for _, r := range rows {
			if got := strings.Contains(run(r.stdin), `"action":"block"`); got != r.block {
				t.Errorf("%s: block directive = %v, want %v", r.name, got, r.block)
			}
		}
	}
	for _, mode := range []struct {
		name, failMode string
		toolBlocks     bool
	}{
		{"per-user closed", "closed", true},
		// A per-user hook bakes closed for every failure; only an outage its
		// current config opens lets the call run (GAP-0315), and this render
		// has no such config, so it blocks like the closed one.
		{"per-user rendered open", "open", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := t.TempDir()
			hookDir := filepath.Join(dir, "hooks")
			opts := SetupOpts{
				DataDir:       filepath.Join(dir, "dc"),
				APIAddr:       refusingAPIAddr(t),
				APIToken:      "tok-test",
				HookFailMode:  mode.failMode,
				GuardrailMode: "action",
				WorkspaceDir:  dir,
			}
			if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, NewHermesConnector()); err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(hookDir, "hermes-hook.sh")
			home := filepath.Join(dir, "dc")
			check(t, func(stdin string) string {
				out, _, _ := runPerUserHookIn(t, home, nil, script, stdin)
				return out
			}, []row{
				{"tool call", tool, mode.toolBlocks},
				{"no event", noEvent, mode.toolBlocks},
				{"pre_llm_call", prompt, false},
			})
		})
	}
	for _, mode := range []struct {
		name, failMode string
		toolBlocks     bool
	}{
		{"managed closed", "closed", true},
		{"managed open", "open", false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			f := newHookSocketFixture(t, "dchv", map[string]any{"action": "allow"})
			if err := os.Remove(f.socket); err != nil {
				t.Fatal(err)
			}
			check(t, func(stdin string) string {
				_, out, _ := runStandaloneShellHookInMode(t, f, NewHermesConnector(), "hermes-hook.sh", nil, stdin, mode.failMode)
				return out
			}, []row{
				{"tool call", tool, mode.toolBlocks},
				{"no event", noEvent, mode.toolBlocks},
				{"pre_llm_call", prompt, false},
			})
		})
	}
}
