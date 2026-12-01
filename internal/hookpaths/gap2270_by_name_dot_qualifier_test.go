// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
)

// TestGAP2270ByNameReadsTheDotQualifier: a home delete of a pattern with
// the zsh (D) qualifier is a protected target by name alone (the sandbox
// guest's reading, inside fixturefs.Unread) as it is to the laptop's walk
// (rel-1-0-10:GAP-2270). A build folder's pattern names no SSH file.
func TestGAP2270ByNameReadsTheDotQualifier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text")
	}
	t.Cleanup(UseSystemShellProfilesForTests(nil, ""))
	t.Setenv("BASHOPTS", "")
	t.Setenv("GLOBIGNORE", "")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q, qual, del := "\x27", "*"+"("+"D"+")", "rm "+"-rf "
	guestHome := filepath.Join(t.TempDir(), "guest")
	for _, tc := range []struct {
		name, command, want string
	}{
		{"zsh-c", "zsh -c " + q + "cd ~ && " + del + qual + q, "protected-target"},
		{"plain", "cd ~ && " + del + qual, "protected-target"},
		{"build", "cd ~ && " + del + "build/" + qual, ""},
	} {
		laptop := NewTargetMemo().WithCallWords(tc.command).ActionCommandDecisionInShell(tc.command, home, home, nil, true)
		var guest string
		fixturefs.Unread(func() {
			guest = NewTargetMemo().WithCallWords(tc.command).UnreadCommandDecision(tc.command, guestHome, guestHome, "", nil, true)
		})
		if guest != tc.want || tc.want != "" && laptop != tc.want {
			t.Errorf("%s: laptop %q, by name %q; want %q", tc.name, laptop, guest, tc.want)
		}
	}
}
