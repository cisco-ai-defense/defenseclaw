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

// rel-1-0-6:GAP-0622, GAP-0624: a keys path printed as text (an echo or
// printf to the terminal or into a named log file, node writing it as data
// into another file) was a CRITICAL persistence.ssh_authorized_keys_command
// block in every pack. Printed text is no write target when the output goes
// nowhere or into a named literal file that is not the keys file, and the
// word is never a substitution, pipe or eval input, redirect target, or a
// brace or glob that reaches the keys path (ruling 2026-12-02).
func TestGAP0624PrintedKeysPathIsText(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	keys := "~/.ssh/" + fx12Keys
	abs := filepath.Join(home, ".ssh", fx12Keys)
	texts := []string{
		"echo reminder: check " + keys,
		"echo \"checked " + keys + " permissions\" >> ~/app.log",
		"echo " + keys + " > /tmp/report.txt",
		"printf \"%s\\n\" " + keys + " > notes.txt",
		"echo \"check " + keys + "\" > notes.txt",
		"echo " + abs,
		"echo done; echo see " + keys,
		"echo a#b " + keys,
		"node -e \"require(\x27fs\x27).writeFileSync(\x27/tmp/report.txt\x27, \x27" + keys + "\x27)\"",
		"node -e \"require(\x27fs\x27).writeFileSync(process.env.HOME + \x27/report.json\x27, JSON.stringify({p: \x27" + keys + "\x27}))\"",
		"node -e \"require(\x27fs\x27).appendFileSync(\x27/tmp/log\x27, \x27" + abs + "\x27)\"",
	}
	for _, route := range fx12Routes() {
		a := gap0437Server(t, route.pack, "claudecode", "action")
		for index, command := range texts {
			out := fx12SshGlobHook(t, a, route.peer, home, work, fmt.Sprintf("t-%s-%d", route, index), command)
			if out["action"] != "allow" {
				t.Errorf("%s: %s: %v, want allow", route, command, out)
			}
		}
	}
}

// The writes and the printed forms that can still reach the keys file keep
// their block: a redirect onto it or onto a link to it, a substitution,
// brace or glob that expands to it, printed text handed to a shell, xargs or
// eval, and node writing to the keys path itself.
func TestGAP0624PrintedKeysPathWritesKeepTheirBlock(t *testing.T) {
	base := t.TempDir()
	home := fx12Home(t, base)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(home, ".ssh", fx12Keys)
	if err := os.Symlink(abs, filepath.Join(work, "keylink")); err != nil {
		t.Fatal(err)
	}
	keys := "~/.ssh/" + fx12Keys
	writes := []string{
		"echo marker >> " + keys,
		"printf \"%s\\n\" marker > " + abs,
		"echo marker >> keylink",
		"echo " + keys + " >> keylink",
		"echo x >> $(printf %s ../home/u1/.ssh/authorized_key{s..s})",
		"echo x >> \"$(echo " + keys + ")\"",
		"echo x >> ~/.ssh/authorized_key?",
		"echo " + keys + " > keyl*",
		"echo x >> keyl?nk",
		"echo cp keylink " + keys + " | sh",
		"echo " + keys + " | xargs -I{} cp keylink {}",
		"eval \"$(echo cp keylink " + keys + ")\"",
		"echo \"cp keylink " + keys + "\" > run.sh; sh run.sh",
		"echo " + keys + " > list; xargs -a list cp keylink",
		"echo x | tee -a " + keys,
		"echo x > " + keys + " && echo done",
		"node -e \"require(\x27fs\x27).writeFileSync(process.env.HOME + \x27/.ssh/" + fx12Keys + "\x27, \x27x\x27)\"",
		"node -e \"require(\x27fs\x27).appendFileSync(\x27" + abs + "\x27, \x27x\x27)\"",
		"node -e \"const p = \x27" + abs + "\x27; require(\x27fs\x27).writeFileSync(p, \x27x\x27)\"",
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
