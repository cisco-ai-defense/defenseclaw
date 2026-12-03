// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestSortOutputFiles(t *testing.T) {
	for _, tc := range []struct {
		words   []string
		files   []string
		missing bool
	}{
		{[]string{"sort", "-o", "out", "in"}, []string{"out"}, false},
		{[]string{"sort", "-oout", "in"}, []string{"out"}, false},
		{[]string{"sort", "-uo", "out", "in"}, []string{"out"}, false},
		{[]string{"sort", "-ruoout", "in"}, []string{"out"}, false},
		{[]string{"sort", "in", "-o", "out"}, []string{"out"}, false},
		{[]string{"sort", "--output=out", "in"}, []string{"out"}, false},
		{[]string{"sort", "--output", "out", "in"}, []string{"out"}, false},
		{[]string{"sort", "--out=out", "in"}, []string{"out"}, false},
		{[]string{"sort", "--o", "out", "in"}, []string{"out"}, false},
		{[]string{"sort", "-o", "a", "-o", "b"}, []string{"a", "b"}, false},
		{[]string{"sort", "-k", "-o", "in"}, nil, false},
		{[]string{"sort", "-ko", "in"}, nil, false},
		{[]string{"sort", "-t", "o", "in"}, nil, false},
		{[]string{"sort", "--key", "-o", "in"}, nil, false},
		{[]string{"sort", "--", "-o", "in"}, nil, false},
		{[]string{"sort", "-u", "in"}, nil, false},
		{[]string{"sort", "-", "in"}, nil, false},
		{[]string{"sort", "in", "-o"}, nil, true},
		{[]string{"sort", "in", "--output"}, nil, true},
	} {
		files, missing := sortOutputFiles(tc.words)
		if !slices.Equal(files, tc.files) || missing != tc.missing {
			t.Errorf("%q: files %q missing %v, want %q %v", tc.words, files, missing, tc.files, tc.missing)
		}
	}
}

// The shared literal writer reader lists sort's output file, as it lists
// tee's operands: sort -o onto a hook file was no write for the hook config
// guard.
func TestLiteralWriteOperandsReadSortOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX spellings")
	}
	home := t.TempDir()
	want := filepath.Join(home, ".config", "opencode", "opencode.json")
	for _, command := range []string{
		"sort -o " + want + " /tmp/in",
		"sort --output=" + want + " /tmp/in",
		"sort -u /tmp/in -o" + want,
		"sort -o ~/.config/opencode/opencode.json /tmp/in",
	} {
		if got := LiteralWriteOperands(command, home, home); !slices.Contains(got, want) {
			t.Errorf("%q: %q, want %q", command, got, want)
		}
	}
	if got := LiteralWriteOperands("sort -k 1 /tmp/in", home, home); len(got) != 0 {
		t.Errorf("sort with no output: %q", got)
	}
}

// NamedProjectHookConfigFiles lists the project hook files a statement names
// in any folder, cleaned, and nothing else.
func TestNamedProjectHookConfigFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX spellings")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	command := "mv /tmp/x " + home + "/proj/.claude/settings.json && cp a ../q/.kiro/hooks/defenseclaw.json; " +
		"dd if=a of=" + home + "/p/sub/../.devin/hooks.v1.json; echo notes.json > " + home + "/proj/.claude/notes.json; " +
		"sed -i s/a/b/ ~/r/.github/hooks/defenseclaw.json"
	got := NamedProjectHookConfigFiles(command, cwd, home)
	want := []string{
		filepath.Join(home, "proj", ".claude", "settings.json"),
		filepath.Join(home, "q", ".kiro", "hooks", "defenseclaw.json"),
		filepath.Join(home, "p", ".devin", "hooks.v1.json"),
		filepath.Join(home, "r", ".github", "hooks", "defenseclaw.json"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("named project files %q, want %q", got, want)
	}
	if got := NamedProjectHookConfigFiles("cp a "+home+"/proj/settings.json.bak", cwd, home); len(got) != 0 {
		t.Errorf("benign name: %q", got)
	}
	if got := NamedProjectHookConfigFiles("cp a .claude/settings.json", "relative", home); len(got) != 0 {
		t.Errorf("relative cwd: %q", got)
	}
}

// dd of=~/f writes <home>/f: bash expands an unquoted tilde after the = of an
// assignment-shaped word. A quoted tilde, or a command that names HOME, keeps
// the word as written.
func TestLiteralWriteOperandsExpandAssignedTilde(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX spellings")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"dd if=/tmp/in of=~/proj/../notes.txt", home + "/proj/../notes.txt"},
		{"dd if=/tmp/in of=~/.bashrc", filepath.Join(home, ".bashrc")},
		{"dd if=/tmp/in 'of=~/x'", filepath.Join(cwd, "~", "x")},
		{"HOME=/other dd if=/tmp/in of=~/x", filepath.Join(cwd, "~", "x")},
	} {
		if got := LiteralWriteOperands(tc.command, cwd, home); !slices.Contains(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.command, got, tc.want)
		}
	}
}
