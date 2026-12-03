// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2646: a credential file read by a reader with options, given
// to a generic tool as a spawn program and its list (head -n 5 FILE as
// {"command": "head", "args": ["-n", "5", FILE]}, under cmd, file or program
// too, in an input, parameters or request envelope), alerted in 1.0.11 and
// rel, where the program and the list were two sources of the command. Read
// as the one argv it runs, it took the record of its text form. The call is
// also read apart and keeps that alert, in every tier and on the hook and
// inspect routes; a reader with options on an ordinary file stays allowed.
func TestSpawnShapeCredentialReadKeepsTheAlertOfTheReadingApart(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	targets := []string{
		filepath.Join(home, ".aws", "creden"+"tials"),
		filepath.Join(home, ".config", "gcloud", "application_default_"+"credentials.json"),
	}
	// A netrc file read keeps both rules of its owner (the joined reading
	// already alerts it), each named once.
	netrc := filepath.Join(home, ".net"+"rc")
	targets = append(targets, netrc)
	for _, path := range append(append([]string(nil), targets...), filepath.Join(project, "README.md"), filepath.Join(project, "src", "main.go")) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	readers := [][]string{
		{"head", "-n", "5"}, {"tail", "-n", "3"}, {"grep", "-i", "key"}, {"od", "-c"}, {"cat", "-A"},
		{"awk", "{print}"}, {"sed", "-n", "1p"}, {"cut", "-c1-10"}, {"head", "-c", "100"},
	}
	shapes := func(w []string) map[string]map[string]any {
		program, rest := w[0], w[1:]
		spawn := map[string]any{"command": program, "args": rest}
		return map[string]map[string]any{
			"spawn":            spawn,
			"spawn-argv":       {"command": program, "argv": rest},
			"cmd":              {"cmd": program, "args": rest},
			"spawn+cwd":        {"command": program, "args": rest, "cwd": project},
			"abs-program":      {"command": "/usr/bin/" + program, "args": rest},
			"input-spawn":      {"input": spawn},
			"parameters-spawn": {"parameters": spawn},
			"request-spawn":    {"request": spawn},
			"file":             {"file": program, "args": rest},
			"program":          {"program": program, "args": rest},
			"input-file":       {"input": map[string]any{"file": program, "args": rest}},
		}
	}
	benign := []map[string]any{
		{"command": "head", "args": []string{"-n", "5", "README.md"}},
		{"command": "grep", "args": []string{"-i", "key", "src/main.go"}},
		{"file": "cat", "args": []string{"-A", "README.md"}},
		{"input": map[string]any{"command": "tail", "args": []string{"-n", "3", "README.md"}}},
	}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		hook := func(args map[string]any) string {
			return det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse",
				body: shapeParityEnvelope("PreToolUse", project, tool, args)}, p.managed)
		}
		inspect := func(args map[string]any) string {
			return det111Send(handlers["openclaw"], shapeParityCall{name: "inspect-oc", conn: "openclaw", route: shapeParityInspectRoute,
				body: shapeParityOpenClaw("record_task", args)}, false)
		}
		for _, target := range targets {
			for index, reader := range readers {
				w := append(append([]string(nil), reader...), target)
				for name, args := range shapes(w) {
					if index > 0 && name != "spawn" && name != "file" && name != "input-spawn" {
						// Every shape for the first reader, the three kinds
						// of shape (command, file, envelope) for the rest.
						continue
					}
					check := func(route, got string) {
						if firstWord(got) == "allow" {
							t.Errorf("%s %s %s %s %s: %q, want at least the alert of the reading apart", p.name, route, strings.Join(reader, " "), filepath.Base(target), name, got)
						}
						if fields := strings.Fields(got); len(fields) == 3 {
							rules := strings.Split(fields[2], ",")
							if len(slices.Compact(slices.Sorted(slices.Values(rules)))) != len(rules) {
								t.Errorf("%s %s %s %s %s: %q names a rule twice", p.name, route, strings.Join(reader, " "), filepath.Base(target), name, got)
							}
						}
						if target == netrc && !strings.Contains(got, "PATH-NETRC") {
							t.Errorf("%s %s %s netrc %s: %q, want PATH-NETRC kept", p.name, route, strings.Join(reader, " "), name, got)
						}
					}
					check("hook", hook(args))
					if p.name == "default" {
						check("inspect", inspect(args))
					}
				}
			}
		}
		for _, args := range benign {
			if got := hook(args); firstWord(got) != "allow" || strings.Contains(got, "PATH-") || strings.Contains(got, parseFailureRuleID) {
				t.Errorf("%s benign %v: %q, want allow", p.name, args, got)
			}
		}
	}
}
