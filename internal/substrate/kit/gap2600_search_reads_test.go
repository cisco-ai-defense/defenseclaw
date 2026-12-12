// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// The kit sends the credentials files the laptop's resolve of a shell call
// records in the actor's file system (Facts.SearchReads): a recursive search
// of a folder holding .env names it, as rg's own rules read it; a search
// that reads none sends none (rel-1-0-10:GAP-2600).
func TestGAP2600KitSendsTheSearchReadsOfTheActorFolder(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	proj := filepath.Join(root, "proj")
	for name, content := range map[string]string{".env": "FAKE=x\n", "main.go": "package main\n", "clean/a.go": "package a\n"} {
		p := filepath.Join(proj, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := filepath.Join(proj, ".env")
	// Warm up lazy hookpaths/actionfacts tables once so cold sync.OnceValue init under -race
	// does not consume the 10 ms searchReadsWithin production budget on slow CI runners.
	warmBody, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s", "cwd": root,
		"tool_name": "Bash", "tool_input": map[string]any{"command": "rg --hidden -c M " + proj}})
	_ = CollectFacts("claudecode", "PreToolUse", warmBody, 1<<20)
	for _, row := range []struct {
		command string
		want    []string
	}{
		{"rg --hidden -c M " + proj, []string{env}},
		{"cd " + proj + " && rg --hidden -c M", []string{env}},
		{"rg -uu -c M " + proj, []string{env}},
		{"grep -r -c M " + proj, []string{env}},
		{`g"r"ep -r -c M ` + proj, []string{env}},
		{"/usr/bin/rg --hidden -c M " + proj, []string{env}},
		{"rg -c M " + proj, nil},
		{"grep -r -c M " + filepath.Join(proj, "clean"), nil},
		{"echo hello", nil},
	} {
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s", "cwd": root,
			"tool_name": "Bash", "tool_input": map[string]any{"command": row.command}})
		var got []string
		if facts := CollectFacts("claudecode", "PreToolUse", body, 1<<20); facts != nil {
			got = facts.SearchReads
		}
		if !slices.Equal(got, row.want) {
			t.Errorf("%q: search reads %q, want %q", row.command, got, row.want)
		}
	}
}

// Past MaxSearchReads files the last slot is the file-unknown read.
func TestGAP2600KitSearchReadsAreBounded(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	for i := range MaxSearchReads + 3 {
		p := filepath.Join(root, "p", "d"+strconv.Itoa(i), ".env")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("FAKE=x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := searchReadsOf("grep -r M "+filepath.Join(root, "p"), root, filepath.Join(root, "home"), time.Now().Add(time.Minute))
	// The bound is the gateway's too (substrateGuestSearchReads): 8, not
	// whatever the constant says (rel-1-0-10:GAP-2769).
	const want = 8
	if MaxSearchReads != want || len(got) != want || got[len(got)-1] != "" {
		t.Fatalf("search reads %q: want %d with the file-unknown read last", got, want)
	}
}

// The kit sends each read once, absolute, clean and at most
// MaxSearchReadBytes long; any other read and every read past
// MaxSearchReads is the one file-unknown "" in the last slot
// (rel-1-0-10:GAP-2763, GAP-2769).
func TestGAP2769KitSearchReadsList(t *testing.T) {
	abs := func(n int) []actionfacts.PathFact {
		var reads []actionfacts.PathFact
		for i := range n {
			reads = append(reads, actionfacts.PathFact{Value: "/p/d" + strconv.Itoa(i) + "/.env"})
		}
		return reads
	}
	long := "/" + strings.Repeat("a", MaxSearchReadBytes) + "/.env"
	for _, row := range []struct {
		name  string
		found []actionfacts.PathFact
		want  []string
	}{
		{"none", nil, nil},
		{"one", []actionfacts.PathFact{{Value: ".env", Resolved: "/p/.env"}}, []string{"/p/.env"}},
		{"twice", []actionfacts.PathFact{{Value: "/p/.env"}, {Value: "/p/./.env"}}, []string{"/p/.env"}},
		{"relative", []actionfacts.PathFact{{Value: "p/.env"}}, []string{""}},
		{"unnamed", []actionfacts.PathFact{{Value: ""}}, []string{""}},
		{"too long", []actionfacts.PathFact{{Value: long}}, []string{""}},
		{"eight", abs(8), searchReadsTestNames(8)},
		{"nine", abs(9), append(searchReadsTestNames(7), "")},
		{"eight and unnamed", append(abs(8), actionfacts.PathFact{}), append(searchReadsTestNames(7), "")},
	} {
		if got := searchReadsList(row.found); !slices.Equal(got, row.want) {
			t.Errorf("%s: %q, want %q", row.name, got, row.want)
		}
	}
}

func searchReadsTestNames(n int) []string {
	var names []string
	for i := range n {
		names = append(names, "/p/d"+strconv.Itoa(i)+"/.env")
	}
	return names
}

// A resolve that does not end by its deadline sends no search reads, not
// the file-unknown read of its cut walk: the call is judged as with a 1.0.11
// kit (rel-1-0-10:GAP-2766).
func TestGAP2766KitSearchReadsPastTheDeadline(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("FAKE=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := "grep -r -c M " + root
	if got := searchReadsOf(command, root, root, time.Now().Add(time.Minute)); !slices.Equal(got, []string{filepath.Join(root, ".env")}) {
		t.Fatalf("in time: %q", got)
	}
	if got := searchReadsOf(command, root, root, time.Now().Add(-time.Millisecond)); got != nil {
		t.Fatalf("past the deadline: %q, want none", got)
	}
	// A deadline that passes while the walk runs: the walk is cut and its
	// file-unknown read is not sent either.
	for i := range 800 {
		if err := os.MkdirAll(filepath.Join(root, "d"+strconv.Itoa(i/40), "e"+strconv.Itoa(i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := searchReadsOf(command, root, root, time.Now().Add(200*time.Microsecond)); got != nil {
		t.Fatalf("deadline passed during the walk: %q, want none", got)
	}
}

// A tool workdir under ~ is not placed (the gateway cannot place it either):
// the kit sends no search reads for the call, as for its other claims, even
// for a search of an absolute folder.
func TestGAP2769KitNoSearchReadsInAnUnresolvedWorkdir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, filepath.Join(home, "p")} {
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("FAKE=x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	search := "grep -r -c M " + root
	for workdir, want := range map[string]bool{"~/p": false, filepath.Join(home, "p"): true} {
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s", "cwd": root,
			"tool_name": "exec_command", "tool_input": map[string]any{"cmd": search, "workdir": workdir}})
		if command, dir, ok := ShellCommandOf("codex", "PreToolUse", body); !ok || command != search || dir != workdir {
			t.Fatalf("%s: shell command %q workdir %q ok=%v", workdir, command, dir, ok)
		}
		facts := CollectFacts("codex", "PreToolUse", body, 1<<20)
		if got := facts != nil && len(facts.SearchReads) > 0; got != want {
			t.Errorf("workdir %s: search reads sent = %v, want %v (%+v)", workdir, got, want, facts)
		}
	}
}

// Only a call that may run a recursive search pays for the second parse.
func TestGAP2600SearchReadsNeeded(t *testing.T) {
	for command, want := range map[string]bool{
		"rg --hidden K .": true, "grep -r K .": true, "egrep -r K .": true, "/usr/bin/rg K": true,
		`g"r"ep -r K .`: true, `r\g K`: true, "gr\\\nep -r K .": true, "x=rg; $x K .": true, "$'\\x72g' K .": true,
		"echo hello": false, "cat README.md": false, "git merge main": false, "go test ./...": false,
		"for i in 1; do $C;f1(){ :;}; done": false,
	} {
		if got := searchReadsNeeded(command); got != want {
			t.Errorf("%q: %v, want %v", command, got, want)
		}
	}
}
