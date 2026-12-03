// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// TestCursorShellEventIsDescribedAsItsShellCall: a Cursor beforeShellExecution
// event names no tool and has no tool_input; its payload is the call, the
// command and its cwd. The gateway judges it as the shell tool with that
// command (connector.CursorTrustedShellArgs), so the hook map describes that
// call: the same map as Cursor's own preToolUse of the shell tool with the
// same command and cwd, the cwd and the files the command writes included. No
// map was made for the event, so a gateway behind ProtectHome had no placement
// for a write only the map shows. An event with no command, or a blank one,
// is described by no map, as before.
func TestCursorShellEventIsDescribedAsItsShellCall(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(filepath.Join(home, ".defenseclaw"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	payload := func(fields map[string]any) []byte {
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, command := range []string{
		"echo x > ~/.defenseclaw/config.yaml",
		"cp a.txt ../.defenseclaw/config.yaml && echo done",
		"git status",
	} {
		event := payload(map[string]any{"hook_event_name": "beforeShellExecution", "conversation_id": "c1",
			"generation_id": "g1", "command": command, "cwd": cwd, "workspace_roots": []string{cwd}})
		call := payload(map[string]any{"hook_event_name": "preToolUse", "conversation_id": "c1",
			"tool_name": "shell", "tool_input": map[string]any{"command": command}, "cwd": cwd})
		got := ResolveConnector("cursor", "", "beforeShellExecution", event)
		want := ResolveConnector("cursor", "", "preToolUse", call)
		if want == "" && command != "git status" {
			t.Fatalf("%q: the shell tool call has no map", command)
		}
		if got == "" && want == "" {
			continue
		}
		gotMap, okGot := Decode(got)
		wantMap, okWant := Decode(want)
		if !okGot || !okWant || !maps.Equal(gotMap, wantMap) {
			t.Errorf("%q: beforeShellExecution map %v (%v), want the shell call map %v (%v)", command, gotMap, okGot, wantMap, okWant)
		}
		if want != "" && gotMap[CWDKey] != cwd {
			t.Errorf("%q: map cwd %q, want %q", command, gotMap[CWDKey], cwd)
		}
	}
	for _, fields := range []map[string]any{
		{"hook_event_name": "beforeShellExecution", "cwd": cwd},
		{"hook_event_name": "beforeShellExecution", "command": "  ", "cwd": cwd},
	} {
		if got := ResolveConnector("cursor", "", "beforeShellExecution", payload(fields)); got != "" {
			t.Errorf("%v: map %q, want none", fields, got)
		}
	}
}
