// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// rel-1-0-10:GAP-2392: a managed hook in a working folder reached through a
// link (macOS /tmp -> /private/tmp) keys its evidence by the folder the agent
// reported, and the gateway asked by the physical folder: no answer matched,
// and cp d/* a/ there was a CRITICAL persistence.ssh_authorized_keys_command
// block in the managed default and strict packs (same at 1.0.10). The
// evidence is read in the gateway's spelling, so the copy is allowed; a copy
// into a link to ~/.ssh or into ~/.ssh itself keeps its block.
func TestGAP2392ManagedCopyInASymlinkedFolderIsAllowed(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	physical := filepath.Join(base, "private", "tmp", "work")
	for _, dir := range []string{filepath.Join(physical, "d"), filepath.Join(physical, "a")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(physical, "d", "x.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(physical, "sshlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "private", "tmp"), filepath.Join(base, "tmp")); err != nil {
		t.Fatal(err)
	}
	logical := filepath.Join(base, "tmp", "work")
	allowed := []string{"cp d/* a/", "cp $f a/", "cp -r d/* a/", "cp d/x.txt a/"}
	blocked := []string{"cp d/* sshlink/", "cp d/* ~/.ssh/", "cp d/x.txt sshlink/" + fx12Keys}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for _, cwd := range []string{logical, physical} {
			for index, command := range allowed {
				out := fx12SshGlobHook(t, a, route.peer, home, cwd, fmt.Sprintf("a-%s-%s-%d", route, filepath.Base(filepath.Dir(cwd)), index), command)
				if out["action"] != "allow" {
					t.Errorf("%s in %s: %s: %v, want allow", route, cwd, command, out)
				}
			}
			for index, command := range blocked {
				out := fx12SshGlobHook(t, a, route.peer, home, cwd, fmt.Sprintf("b-%s-%s-%d", route, filepath.Base(filepath.Dir(cwd)), index), command)
				if out["action"] != "block" || !slices.Contains(fx12RuleIDs(out), "persistence.ssh_authorized_keys_command") {
					t.Errorf("%s in %s: %s: %v, want the authorized keys block", route, cwd, command, out)
				}
			}
		}
	}
}
