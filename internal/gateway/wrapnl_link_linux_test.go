// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDotPathThroughLinkKeepsProtectedWrite(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh", "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "child"), filepath.Join(home, "pivot")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	command := "truncate -s0 " + filepath.Join(home, "pivot") + "/../authorized_keys"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for route, got := range wrapNLDecisions(handlers, pack.managed, home, command) {
			if !strings.HasPrefix(got, "block ") {
				t.Errorf("%s %s: linked protected write %q", pack.name, route, got)
			}
		}
	}
}
