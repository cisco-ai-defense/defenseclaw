// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

// rel-1-0-10:GAP-2401: cp -l, -s, --link and --symbolic-link make links, not
// copies: each source becomes a link target and the destination a link, as
// with ln. Read as a copy, cp -l KEYS backup/ was a read of the keys file,
// though backup/<name> is then the same file. A plain cp keeps its read and
// write.
func TestGAP2401CopyLinkModesAreLinks(t *testing.T) {
	kinds := func(command string) map[Kind]int {
		r := Extract(Call{Surface: SurfaceShell, Command: command}, Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/w"})
		out := map[Kind]int{}
		for _, e := range r.Effects {
			if e.Target.Type == TargetPath {
				out[e.Kind]++
			}
		}
		return out
	}
	for _, command := range []string{"cp -l a b/", "cp -s a b/", "cp --link a b/", "cp --symbolic-link a b/", "cp -al a b/", "cp -l -t b a"} {
		got := kinds(command)
		if got[KindLink] != 2 || got[KindRead] != 0 || got[KindWrite] != 0 {
			t.Errorf("%s: path effects %v, want two links (target and link) and no read or write", command, got)
		}
	}
	if got := kinds("cp -p a b/"); got[KindRead] != 1 || got[KindWrite] != 1 || got[KindLink] != 0 {
		t.Errorf("cp -p a b/: path effects %v, want one read and one write", got)
	}
}
