// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// gap2429Tree is a readable project folder with sources to copy: build/
// (a.js, b.js), d/ (a.txt, b.txt), dist/ and the destinations out/, a/.
func gap2429Tree(t *testing.T, base, home string) string {
	t.Helper()
	work := filepath.Join(base, "work")
	for _, dir := range []string{"build", "d", "dist", "out", "a"} {
		if err := os.MkdirAll(filepath.Join(work, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"build/a.js", "build/b.js", "d/a.txt", "d/b.txt", "dist/x.txt"} {
		if err := os.WriteFile(filepath.Join(work, file), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return work
}

// rel-1-0-10:GAP-2429: a copy of a source pattern after a static cd
// (cd build && cp *.js ../out/) failed closed under a managed hook peer in a
// readable folder, while the same copy without the cd was allowed: the
// destinations of a pattern copy were listed only for a call alone. They are
// now listed for a copy that static cd statements place below the request
// folder too, so the copy is judged as the plain one in every route.
func TestGAP2429CdPlacedPatternCopyIsJudgedAsThePlainCopy(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := gap2429Tree(t, base, home)
	copies := []string{
		"cp build/*.js out/",
		"cd build && cp *.js ../out/",
		"cd build; cp *.js ../out/",
		"cd " + work + " && cp d/*.txt a/",
		"cd d && cp *.txt ../a/",
		"(cd d && cp *.txt ../a/)",
	}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for index, command := range copies {
			out := fx12SshGlobHook(t, a, route.peer, home, work, fmt.Sprintf("c-%s-%d", route, index), command)
			if out["action"] != "allow" {
				t.Errorf("%s: %s: %v, want allow", route, command, out)
			}
		}
	}
}

// The forms that reach the keys folder keep their block: a cd into it or
// into home, a destination or a destination child that links to it, a cd
// through a folder link whose parent is the keys folder, and a copy onto it.
func TestGAP2429CdPlacedPatternCopyIntoTheKeysFolderKeepsItsBlock(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := gap2429Tree(t, base, home)
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(ssh, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssh, "a.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "d", fx12Keys), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"sshlink":     ssh,
		"sublink":     filepath.Join(ssh, "sub"),
		"a/a.js":      filepath.Join(ssh, fx12Keys),
		"keydir/x.js": filepath.Join(ssh, fx12Keys),
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, link)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(work, link)); err != nil {
			t.Fatal(err)
		}
	}
	writes := []string{
		"cd ~/.ssh && cp $f .",
		"cd ~ && cp $f .ssh/",
		"cd ~/.ssh && cp *.txt " + fx12Keys,
		"cd ~ && cp d/* .ssh/",
		"cd build && cp *.js ../sshlink/",
		"cd build && cp *.js ../a/",
		"cd build && cp *.js ~/.ssh/",
		"cd sublink && cp ../../work/d/*.txt ../",
		"cd d && cp *_keys ../sshlink/",
		"cd d && cp * ../sshlink/",
	}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for index, command := range writes {
			out := fx12SshGlobHook(t, a, route.peer, home, work, fmt.Sprintf("w-%s-%d", route, index), command)
			if out["action"] != "block" {
				t.Errorf("%s: %s: %v, want block", route, command, out)
			}
		}
	}
}
