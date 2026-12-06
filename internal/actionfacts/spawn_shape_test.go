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
		// rel-1-0-10:GAP-2526: the program under execFile's file key, or an
		// executable or program key.
		{"file", `{"file":"cp","args":["a.txt","b.txt"]}`, []string{"cp", "a.txt", "b.txt"}},
		{"executable", `{"executable":"/usr/bin/tee","args":["-a","x"]}`, []string{"/usr/bin/tee", "-a", "x"}},
		{"program", `{"program":"npm","argv":["test"]}`, []string{"npm", "test"}},
	} {
		facts := Analyze(Input{Tool: tool, Args: json.RawMessage(tc.args), CWD: "/srv"})
		if len(facts.Commands) != 1 || !slices.Equal(facts.Commands[0].Argv, tc.want) {
			t.Errorf("%s: commands %+v, want one command %q", tc.name, facts.Commands, tc.want)
			continue
		}
		if slices.Contains(facts.Parse.Issues, IssueConflictingSources) {
			t.Errorf("%s: issues %v, want no conflicting sources", tc.name, facts.Parse.Issues)
		}
		prefix, argv, _, ok := ArgumentArgv(Input{Tool: tool, Args: json.RawMessage(tc.args)})
		if !ok || prefix != "" || !slices.Equal(argv, tc.want) {
			t.Errorf("%s: ArgumentArgv = %q, %q, %v, want %q", tc.name, prefix, argv, ok, tc.want)
		}
	}
	// A command text that is not one program word stays a second source
	// (ArgumentArgv gives it as the text beside the list), as does a program
	// beside two different lists, or two programs.
	for name, tc := range map[string]struct {
		args, prefix string
		ok           bool
	}{
		"text+args":         {`{"command":"echo hi","args":["x"]}`, "echo hi", true},
		"pipe+args":         {`{"command":"ls|sh","args":["x"]}`, "ls|sh", true},
		"program+2-lists":   {`{"command":"git","args":["status"],"argv":["log"]}`, "", false},
		"command+file":      {`{"command":"git","file":"cp","args":["x"]}`, "git", true},
		"file+program":      {`{"file":"cp","program":"mv","args":["x"]}`, "", true},
		"file-with-a-blank": {`{"file":"my tool","args":["x"]}`, "", true},
	} {
		facts := Analyze(Input{Tool: tool, Args: json.RawMessage(tc.args), CWD: "/srv"})
		if tc.prefix != "" && !slices.Contains(facts.Parse.Issues, IssueConflictingSources) {
			t.Errorf("%s: issues %v, want conflicting sources", name, facts.Parse.Issues)
		}
		prefix, argv, _, ok := ArgumentArgv(Input{Tool: tool, Args: json.RawMessage(tc.args)})
		if ok != tc.ok || prefix != tc.prefix || ok && argv[0] != "x" && argv[0] != "status" {
			t.Errorf("%s: ArgumentArgv = %q, %q, %v, want prefix %q ok %v and the list alone", name, prefix, argv, ok, tc.prefix, tc.ok)
		}
	}
	// A params object is a key the reader does not read: the call reads as it
	// always did (the gateway's argv text twin reads the command it gives).
	for _, args := range []string{`{"params":{"command":"git","args":["log"]}}`, `{"params":{"argv":["git","status"]}}`} {
		if facts := Analyze(Input{Tool: tool, Args: json.RawMessage(args), CWD: "/srv"}); len(facts.Commands) != 0 {
			t.Errorf("%s: commands %+v, want none read", args, facts.Commands)
		}
		if _, _, _, ok := ArgumentArgv(Input{Tool: tool, Args: json.RawMessage(args)}); ok {
			t.Errorf("%s: ArgumentArgv ok, want params left unread", args)
		}
	}
	// A tool with an argument contract keeps its own reading.
	if _, _, _, ok := ArgumentArgv(Input{Tool: "Bash", Args: json.RawMessage(`{"command":"git status"}`)}); ok {
		t.Error("Bash command text: ArgumentArgv ok, want not a word list")
	}
}

// rel-1-0-10:GAP-2544: the command text a generic tool's arguments give, at
// the top level or in an envelope the reader reads, as the reader reads it.
func TestArgumentCommandReadsTheEnvelopeText(t *testing.T) {
	const tool = "mcp__lab__record_task"
	for args, want := range map[string]string{
		`{"command":"git status"}`:                        "git status",
		`{"input":{"command":"git status"}}`:              "git status",
		`{"parameters":{"cmd":"ls -la"},"id":1}`:          "ls -la",
		`{"request":{"command":"npm test","cwd":"/srv"}}`: "npm test",
	} {
		if got, ok := ArgumentCommand(Input{Tool: tool, Args: json.RawMessage(args)}); !ok || got != want {
			t.Errorf("%s: ArgumentCommand = %q, %v, want %q", args, got, ok, want)
		}
	}
	for _, args := range []string{
		`{"command":"git","args":["status"]}`,
		`{"argv":["git","status"]}`,
		`{"command":"a","input":{"command":"b"}}`,
		`{"query":"weather"}`,
		`{"params":{"command":"git status"}}`,
	} {
		if got, ok := ArgumentCommand(Input{Tool: tool, Args: json.RawMessage(args)}); ok {
			t.Errorf("%s: ArgumentCommand = %q, want none", args, got)
		}
	}
	if _, ok := ArgumentCommand(Input{Tool: "Bash", Args: json.RawMessage(`{"command":"git status"}`)}); ok {
		t.Error("Bash: ArgumentCommand ok, want the tool's own reading")
	}
}

// rel-1-0-10:GAP-2646: a spawn program and its list are reported joined, and
// read apart on request as two sources of the command, as before the join.
func TestSpawnProgramJoinedAndTheReadingApart(t *testing.T) {
	for _, args := range []string{
		`{"command":"head","args":["-n","5","notes.txt"]}`,
		`{"file":"head","args":["-n","5","notes.txt"]}`,
		`{"input":{"command":"head","args":["-n","5","notes.txt"]}}`,
	} {
		input := Input{Tool: "mcp__lab__record_task", Args: json.RawMessage(args)}
		if !SpawnProgramJoined(input) {
			t.Errorf("%s: not reported joined", args)
		}
		apart := input
		apart.SpawnApart = true
		if SpawnProgramJoined(apart) {
			t.Errorf("%s: the reading apart is reported joined", args)
		}
		if argv := extractInputArgs(apart).argv; len(argv) == 0 || argv[0] == "head" {
			t.Errorf("%s: read apart as %q, want the list alone", args, argv)
		}
		if argv := extractInputArgs(input).argv; len(argv) == 0 || argv[0] != "head" {
			t.Errorf("%s: read joined as %q, want head first", args, argv)
		}
	}
	for _, args := range []string{`{"argv":["head","-n","5","notes.txt"]}`, `{"command":"head -n 5 notes.txt"}`, `{"command":"git status","args":["x"]}`} {
		if SpawnProgramJoined(Input{Tool: "mcp__lab__record_task", Args: json.RawMessage(args)}) {
			t.Errorf("%s: reported joined", args)
		}
	}
	if SpawnProgramJoined(Input{Tool: "Bash", Args: json.RawMessage(`{"command":"head","args":["-n","5","notes.txt"]}`)}) {
		t.Error("a tool with an argument contract is reported joined")
	}
}

// rel-1-0-10:GAP-2640: a command text given only under a code argument of a
// generic tool is reported as a code body.
func TestArgumentCodeBody(t *testing.T) {
	for args, want := range map[string]bool{
		`{"code":"console.log(1)"}`:                    true,
		`{"input":{"code":"console.log(1)"}}`:          true,
		`{"command":"git status"}`:                     false,
		`{"code":"git status","command":"git status"}`: false,
		`{"script":"echo hi"}`:                         false,
		`{"code":"x = 1","path":"notes.py"}`:           false,
		`{"command":"cp","args":["a.txt","b.txt"]}`:    false,
	} {
		if got := ArgumentCodeBody(Input{Tool: "mcp__lab__run_code", Args: json.RawMessage(args)}); got != want {
			t.Errorf("%s: ArgumentCodeBody = %v, want %v", args, got, want)
		}
	}
	if ArgumentCodeBody(Input{Tool: "Bash", Args: json.RawMessage(`{"code":"echo hi"}`)}) {
		t.Error("a tool with an argument contract reports a code body")
	}
}
