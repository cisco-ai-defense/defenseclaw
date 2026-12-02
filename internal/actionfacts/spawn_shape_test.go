// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"slices"
	"testing"
)

// rel-1-0-10:GAP-2440: on a tool with no argument contract (an MCP tool) a
// program under a command key beside an argument list runs as the one argv
// PROGRAM ARGS. It was read as two sources of one command: the program was
// dropped and the list was read as the command (cp a.txt KEYS read as the
// program a.txt).
func TestSpawnShapeReadsAsOneArgv(t *testing.T) {
	const tool = "mcp__lab__record_task"
	for _, tc := range []struct {
		name, args string
		want       []string
	}{
		{"spawn", `{"command":"git","args":["status"]}`, []string{"git", "status"}},
		{"spawn-argv", `{"command":"npm","argv":["test"]}`, []string{"npm", "test"}},
		{"spawn-cmd", `{"cmd":"ls","args":["-la","/tmp"]}`, []string{"ls", "-la", "/tmp"}},
		{"execve", `{"command":"git","argv":["git","status"]}`, []string{"git", "status"}},
		{"windows-program", `{"command":"C:\\Tools\\x.exe","args":["/q"]}`, []string{`C:\Tools\x.exe`, "/q"}},
		{"wrapped", `{"input":{"command":"git","args":["log"]}}`, []string{"git", "log"}},
		{"argv-only", `{"argv":["git","status"]}`, []string{"git", "status"}},
	} {
		facts := Analyze(Input{Tool: tool, Args: json.RawMessage(tc.args), CWD: "/srv"})
		if len(facts.Commands) != 1 || !slices.Equal(facts.Commands[0].Argv, tc.want) {
			t.Errorf("%s: commands %+v, want one command %q", tc.name, facts.Commands, tc.want)
			continue
		}
		if slices.Contains(facts.Parse.Issues, IssueConflictingSources) {
			t.Errorf("%s: issues %v, want no conflicting sources", tc.name, facts.Parse.Issues)
		}
		argv, _, ok := ArgumentArgv(Input{Tool: tool, Args: json.RawMessage(tc.args)})
		if !ok || !slices.Equal(argv, tc.want) {
			t.Errorf("%s: ArgumentArgv = %q, %v, want %q", tc.name, argv, ok, tc.want)
		}
	}
	// A command text that is not one program word stays a second source, as
	// does a program beside two different lists.
	for name, args := range map[string]string{
		"text+args":       `{"command":"echo hi","args":["x"]}`,
		"pipe+args":       `{"command":"ls|sh","args":["x"]}`,
		"program+2-lists": `{"command":"git","args":["status"],"argv":["log"]}`,
	} {
		facts := Analyze(Input{Tool: tool, Args: json.RawMessage(args), CWD: "/srv"})
		if !slices.Contains(facts.Parse.Issues, IssueConflictingSources) {
			t.Errorf("%s: issues %v, want conflicting sources", name, facts.Parse.Issues)
		}
		if _, _, ok := ArgumentArgv(Input{Tool: tool, Args: json.RawMessage(args)}); ok {
			t.Errorf("%s: ArgumentArgv ok, want no single word list", name)
		}
	}
	// A tool with an argument contract keeps its own reading.
	if _, _, ok := ArgumentArgv(Input{Tool: "Bash", Args: json.RawMessage(`{"command":"git status"}`)}); ok {
		t.Error("Bash command text: ArgumentArgv ok, want not a word list")
	}
}
