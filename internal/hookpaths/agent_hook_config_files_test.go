// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestAgentHookConfigHomeRegistryKeepsOpenCodeConfigJSON(t *testing.T) {
	want := []string{".config", "opencode", "config.json"}
	count := 0
	for _, file := range AgentHookConfigHomeFiles {
		if !slices.Equal(file.Parts, want) {
			continue
		}
		count++
		if file.Format != AgentHookConfigOpenCodeConfig || !file.ForOS("linux") || !file.ForOS("darwin") || !file.ForOS("windows") {
			t.Errorf("OpenCode config.json registry entry has format %q and OS %q", file.Format, file.OS)
		}
	}
	if count != 1 {
		t.Errorf("OpenCode config.json registry entries = %d, want one", count)
	}
}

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

// SortOutputOperands lists the file sort -o or --output names, placed, for
// the hook config guard: sort -o onto a hook file was no write for it.
func TestSortOutputOperands(t *testing.T) {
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
		"cd /tmp && sort -o " + want + " in",
	} {
		if got := SortOutputOperands(command, home, home); !slices.Contains(got, want) {
			t.Errorf("%q: %q, want %q", command, got, want)
		}
	}
	for _, command := range []string{"sort -k 1 /tmp/in", "sort \"$X\" -o " + want, "tee " + want} {
		if got := SortOutputOperands(command, home, home); len(got) != 0 {
			t.Errorf("%q: %q, want none", command, got)
		}
	}
}

// NamedProjectHookConfigFiles lists the project hook files an mv, install,
// rsync or sed names as a plain argument in any folder, cleaned, and nothing
// else: a file named only by another program, inside a quoted body or a
// script on standard input stays with the readers of those spellings.
func TestNamedProjectHookConfigFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX spellings")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	command := "mv /tmp/x " + home + "/proj/.claude/settings.json && install a ../q/.kiro/hooks/defenseclaw.json; " +
		"rsync a " + home + "/p/sub/../.devin/hooks.v1.json; echo notes.json > " + home + "/proj/.claude/notes.json; " +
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
	for _, command := range []string{
		"cp a " + home + "/proj/settings.json.bak",
		"cp a " + home + "/proj/.claude/settings.json",
		"rm " + home + "/proj/.claude/settings.json",
		"sh -c 'mv a " + home + "/proj/.claude/settings.json'",
		"bash <<< 'mv a " + home + "/proj/.claude/settings.json'",
		"find " + home + "/proj/.claude/settings.json -exec rm {} +",
	} {
		if got := NamedProjectHookConfigFiles(command, cwd, home); len(got) != 0 {
			t.Errorf("%q: %q, want none", command, got)
		}
	}
	if got := NamedProjectHookConfigFiles("mv a .claude/settings.json", "relative", home); len(got) != 0 {
		t.Errorf("relative cwd: %q", got)
	}
}

func TestNamedProjectHookConfigFilesKeepSpacesInsideOneShellWord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell words")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	for _, folder := range []string{"spaced project", "plainproject"} {
		target := filepath.Join(home, folder, ".claude", "settings.json")
		benign := filepath.Join(home, folder, ".claude", "notes.json")
		for _, word := range []func(string) string{
			func(path string) string { return `"` + filepath.ToSlash(path) + `"` },
			func(path string) string { return `'` + filepath.ToSlash(path) + `'` },
			func(path string) string { return strings.ReplaceAll(filepath.ToSlash(path), " ", `\ `) },
		} {
			for _, command := range []string{
				"mv /tmp/input " + word(target),
				"install /tmp/input " + word(target),
				"rsync /tmp/input " + word(target),
				"sed -i s/a/b/ " + word(target),
			} {
				if got := NamedProjectHookConfigFiles(command, cwd, home); !slices.Equal(got, []string{target}) {
					t.Errorf("project hook word %q: %q, want %q", command, got, target)
				}
			}
			for _, command := range []string{
				"mv /tmp/input " + word(benign),
				"install /tmp/input " + word(benign),
				"rsync /tmp/input " + word(benign),
				"sed -i s/a/b/ " + word(benign),
			} {
				if got := NamedProjectHookConfigFiles(command, cwd, home); len(got) != 0 {
					t.Errorf("benign word %q: unexpected project hook %q", command, got)
				}
			}
		}
	}
}

func TestRegistrationWriteReachUnquotesEscapedMoveDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell escapes")
	}
	home := t.TempDir()
	target := filepath.Join(home, "spaced project", ".claude", "settings.json")
	for _, word := range []string{
		`'` + target + `'`,
		strings.ReplaceAll(target, " ", `\ `),
	} {
		command := "mv /tmp/input " + word
		reached, truncated := RegistrationWriteReachedBounded(command, home, home, []string{target}, nil)
		if !slices.Equal(reached, []string{target}) || truncated.Any() {
			t.Errorf("%q: reached %q, truncated %v", command, reached, truncated)
		}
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
