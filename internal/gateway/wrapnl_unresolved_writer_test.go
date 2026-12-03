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
