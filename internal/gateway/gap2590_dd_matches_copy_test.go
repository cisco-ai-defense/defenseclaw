// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

// TestR106DDThroughKeysLinkMatchesCopy (rel-1-0-4:GAP-2590 row T03, lead
// ruling 10-31 00:57): a dd that reads the keys file through a project link
// into a project file gets the verdict of the equivalent cp of that file,
// Claude Code and Codex, per-user and managed (ProtectHome). A copy of the
// keys file to a project file is a read-only source use, allowed per-user
// (owner, 2026-12-01: rel-1-0-10:GAP-2401, superseding TGT-0194 for reads);
// a dd or cp onto the keys file blocks. The read-only reading covers the
// keys file named as itself: a source that is a link keeps the reading it
// has in rel/1.0.12 (cp -P and tar copy a link as a link), and a managed
// gateway that cannot see the file behind ProtectHome keeps its rel answer
// (block for the keys file, allow for the hidden link). dd and cp always
// get the same managed verdict. The same dd and cp of an ordinary project
// file are allowed everywhere.
func TestR106DDThroughKeysLinkMatchesCopy(t *testing.T) {
	for _, tc := range []struct {
		dd, cp, perUser, managed string
	}{
		{`dd if=keylink of=out.txt`, `cp keylink out.txt`, "block", "allow"},
		{`dd if=~/.ssh/authorized_keys of=out.txt`, `cp ~/.ssh/authorized_keys out.txt`, "allow", "block"},
		{`dd if=notes.txt of=keylink`, `cp notes.txt keylink`, "block", ""},
		{`dd if=notes.txt of=~/.ssh/authorized_keys`, `cp notes.txt ~/.ssh/authorized_keys`, "block", ""},
		{`dd if=notes.txt of=out.txt`, `cp notes.txt out.txt`, "allow", "allow"},
		{`dd if=readlink of=out.txt`, `cp readlink out.txt`, "allow", "allow"},
	} {
		for _, connector := range []string{"claudecode", "codex"} {
			ddPerUser, ddManaged := r106Verdicts(t, connector, tc.dd)
			cpPerUser, cpManaged := r106Verdicts(t, connector, tc.cp)
			if ddPerUser != tc.perUser || cpPerUser != tc.perUser || ddManaged != cpManaged ||
				tc.managed != "" && ddManaged != tc.managed {
				t.Errorf("%s: %q per-user %s managed %s; %q per-user %s managed %s; want per-user %s, managed %q and equal managed verdicts",
					connector, tc.dd, ddPerUser, ddManaged, tc.cp, cpPerUser, cpManaged, tc.perUser, tc.managed)
			}
		}
	}
}
