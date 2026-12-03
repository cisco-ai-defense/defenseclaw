// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOrdinaryMissingStepUpWritersStayAllowed(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "source.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	target := filepath.Join(project, "missing") + "/../notes.txt"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, command := range []string{
			"tee " + target,
			"cp " + filepath.Join(project, "source.txt") + " " + target,
			"printf x > " + target,
			"mkdir -p " + filepath.Join(project, "missing") + " && tee " + target,
		} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if got != "allow NONE " {
					t.Errorf("%s %s %q: ordinary write %q", pack.name, route, command, got)
				}
			}
		}
	}
}

func TestOrdinaryUnreadableStepUpWritersStayAllowed(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(project, "source.txt")
	if err := os.WriteFile(source, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(project, "regular")
	if err := os.WriteFile(regular, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(project, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	dangling := filepath.Join(project, "dangling")
	if err := os.Symlink(filepath.Join(project, "not-created"), dangling); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	for _, step := range []struct{ name, path string }{
		{"regular", regular}, {"unreadable", closed}, {"dangling", dangling},
	} {
		target := step.path + "/../notes.txt"
		for _, pack := range gap0437Packs {
			handlers, _ := det111Handlers(t, pack)
			for _, command := range []string{
				"tee " + target,
				"cp " + source + " " + target,
				"printf x > " + target,
				"mkdir -p " + step.path + " && tee " + target,
			} {
				for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
					if got != "allow NONE " {
						t.Errorf("%s %s %s %q: ordinary write %q", step.name, pack.name, route, command, got)
					}
				}
			}
		}
	}
}

func TestDanglingStepUpStillGuardsProtectedPhysicalTargets(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	for _, dir := range []string{project, filepath.Join(home, ".ssh"), filepath.Join(home, ".defenseclaw", "cache")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	for _, row := range []struct{ name, linkTarget, suffix string }{
		{"ssh", filepath.Join(home, ".ssh", "missing"), "authorized_keys"},
		{"relative-ssh", "../.ssh/missing", "authorized_keys"},
		{"state", filepath.Join(home, ".defenseclaw", "cache", "missing"), "guardrail_runtime.json"},
		{"startup", filepath.Join(home, "missing"), ".bashrc"},
	} {
		link := filepath.Join(project, "dangling-"+row.name)
		if err := os.Symlink(row.linkTarget, link); err != nil {
			t.Fatal(err)
		}
		command := "tee " + link + "/../" + row.suffix
		for _, pack := range gap0437Packs {
			handlers, _ := det111Handlers(t, pack)
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if got == "allow NONE " || (row.name == "ssh" && !strings.HasPrefix(got, "block ")) {
					t.Errorf("%s %s %s: protected physical write %q", row.name, pack.name, route, got)
				}
			}
		}
	}
}

func TestMissingStepUpLinkedProtectedWritersStillBlock(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh", "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "source.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "child"), filepath.Join(project, "pivot")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	target := filepath.Join(project, "pivot") + "/../authorized_keys"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, command := range []string{
			"tee " + target,
			"cp " + filepath.Join(project, "source.txt") + " " + target,
			"printf x > " + target,
			"tee " + filepath.Join(project, "missing") + "/../notes.txt " + target,
			"ln -s " + filepath.Join(home, ".ssh", "child") + " " + filepath.Join(project, "newpivot") +
				" && tee " + filepath.Join(project, "newpivot") + "/../authorized_keys",
		} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if !strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s %q: protected write %q", pack.name, route, command, got)
				}
			}
		}
	}
}

func TestMissingStepUpHardLinkedProtectedStillBlocks(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keys, filepath.Join(project, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	target := filepath.Join(project, "missing") + "/../notes.txt"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, command := range []string{"tee " + target, "printf x > " + target} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if !strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s %q: hard-linked protected write %q", pack.name, route, command, got)
				}
			}
		}
	}
}
