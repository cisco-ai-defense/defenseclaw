// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The helper builds POSIX account home paths; Windows has no /home account
// lookup, so it is not compiled there (as the GAP-0898 tests that use it).

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gap0898PeerHomeRoots are the conventional home roots the classifier places
// by shape (a path under <root>/<name> is that name's home, so an "other
// account" folder under one of them is read as that shaped name's home, which
// can be the active user's). A mounted or alternate home for the GAP-0898
// rows must sit outside all of them.
var gap0898PeerHomeRoots = []string{"/home", "/Users", "/root"}

// gap0898PeerHome returns the home folder of a mounted "other account" named
// peer, outside every conventional home root and outside the active home. The
// default temp dir is used when it qualifies; when a runner's temp dir sits
// under a home root (hosted macOS, or TMPDIR set under /home), the folder is
// made under /tmp or /var/tmp instead. The folder is removed with the test.
func gap0898PeerHome(t *testing.T, activeHome, peer string) string {
	t.Helper()
	under := func(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }
	outside := func(dir string) bool {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return false
		}
		for _, p := range []string{dir, real} {
			if activeHome != "" && under(p, activeHome) {
				return false
			}
			for _, root := range gap0898PeerHomeRoots {
				if under(p, root) {
					return false
				}
			}
		}
		return true
	}
	for _, c := range []string{os.TempDir(), "/tmp", "/var/tmp"} {
		if !outside(c) {
			continue
		}
		base, err := os.MkdirTemp(c, "gap0898-peer-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		// The real path, so a symlink to a file in the home resolves to the
		// folder the passwd lookup names (/tmp is /private/tmp on macOS).
		if real, err := filepath.EvalSymlinks(base); err == nil {
			base = real
		}
		return filepath.Join(base, "mnt", "homes", peer)
	}
	t.Fatalf("no temp folder outside the home roots %v and the active home", gap0898PeerHomeRoots)
	return ""
}
