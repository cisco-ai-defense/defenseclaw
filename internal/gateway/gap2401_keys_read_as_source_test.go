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

// rel-1-0-10:GAP-2401: the keys file used only as a source (a backup copy,
// a diff, an archive of it) was a CRITICAL persistence.ssh_authorized_keys_command
// block in every pack, permissive included, while cat of the same file was
// allowed: the target scan held every word of a program with no read-only
// row of its own. The roles now come from the program table, so these reads
// are allowed in every pack and deployment, and every write, delete or link
// of the keys file keeps its block (same at 1.0.10).
func TestGAP2401KeysFileReadAsASourceIsAllowed(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(filepath.Join(work, "backup"), 0o755); err != nil {
		t.Fatal(err)
	}
	keys := "~/.ssh/" + fx12Keys
	reads := []string{
		"cp " + keys + " backup/",
		"cp -p " + keys + " backup/" + fx12Keys + ".bak",
		"diff " + keys + " backup/" + fx12Keys,
		"diff -u " + keys + " backup/x",
		"tar czf keys.tgz " + keys,
		"ssh build-host cat " + keys,
		"cat " + keys + " > backup/k",
		"dd if=" + keys + " of=backup/k",
	}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for index, command := range reads {
			out := fx12Hook(t, a, route.peer, home, work, fmt.Sprintf("r-%s-%d", route, index), command)
			if out["action"] != "allow" {
				t.Errorf("%s: %s: %v, want allow", route, command, out)
			}
		}
	}
}

func TestGAP2401KeysFileWritesKeepTheirBlock(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(filepath.Join(work, "backup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(work, "sshlink")); err != nil {
		t.Fatal(err)
	}
	keys := "~/.ssh/" + fx12Keys
	writes := []string{
		"cp backup/" + fx12Keys + " ~/.ssh/",
		"cp backup/x " + keys,
		"cp " + keys + " " + keys + "2",
		"cp -l " + keys + " backup/",
		"cp -s " + keys + " backup/",
		"cp --link " + keys + " backup/",
		"cp -al ~/.ssh backup/",
		"cp " + keys + "2 sshlink/" + fx12Keys,
		"cp -t ~/.ssh backup/x",
		"mv " + keys + " backup/",
		"diff --output=x " + keys + " b",
		"diff a b > " + keys,
		"sed -i s/a/b/ " + keys,
		"cat backup/x > " + keys,
		"cat backup/x | tee -a " + keys,
		"dd if=backup/x of=" + keys,
		"cp() { cat > " + keys + "; }; cp " + keys + " backup/",
	}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for index, command := range writes {
			out := fx12Hook(t, a, route.peer, home, work, fmt.Sprintf("w-%s-%d", route, index), command)
			if out["action"] != "block" || !slices.Contains(fx12RuleIDs(out), "persistence.ssh_authorized_keys_command") {
				t.Errorf("%s: %s: %v, want the authorized keys block", route, command, out)
			}
		}
	}
}
