// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package kit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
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
	got := searchReadsOf("grep -r M "+filepath.Join(root, "p"), root, filepath.Join(root, "home"))
	if len(got) != MaxSearchReads || got[len(got)-1] != "" {
		t.Fatalf("search reads %q: want %d with the file-unknown read last", got, MaxSearchReads)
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
