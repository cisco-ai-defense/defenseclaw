//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func gap2436HealRequest(home string) CopilotVSCodeUserRequest {
	return CopilotVSCodeUserRequest{Home: home, GOOS: "windows", HookBinary: gap2436HookBinary, HookFile: true}
}

// rel-1-0-10 GAP-2436 (c): the account's row cannot replace a file denied to
// it, so the LocalSystem half removes it by handle (it holds DefenseClaw's
// bytes and a new file there is readable), and the row writes it again: the
// file is back in place and a second pass changes nothing.
func TestGAP2436SystemHealRemovesAnUnreadableFileAndTheRowWritesItAgain(t *testing.T) {
	for name, rights := range map[string]windows.ACCESS_MASK{
		"deny read":                windows.GENERIC_READ,
		"deny read extended attrs": windows.FILE_READ_EA,
	} {
		t.Run(name, func(t *testing.T) {
			home, path, account := gap2436Place(t)
			gap2436Entry(t, path, account, windows.DENY_ACCESS, rights, windows.NO_INHERITANCE)
			removed, err := HealCopilotVSCodeUserFileAccess(gap2436HealRequest(home), account)
			if err != nil || !slices.Equal(removed, []string{path}) {
				t.Fatalf("heal: removed %v err %v, want %s", removed, err, path)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("the file is still there: %v", err)
			}
			result, err := EnsureCopilotVSCodeUser(gap2436HealRequest(home))
			if err != nil || !result.HookFileOK {
				t.Fatalf("row: %+v %v", result, err)
			}
			ownAs(t, path, account)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2436HookBinary); !file {
				t.Fatal("status after the heal: not in place")
			}
			if again, err := HealCopilotVSCodeUserFileAccess(gap2436HealRequest(home), account); err != nil || len(again) != 0 {
				t.Fatalf("a second heal removed %v (%v), want nothing", again, err)
			}
		})
	}
}

// The LocalSystem half never removes what a new file would not fix (the
// folder takes the read away), what is not DefenseClaw's (other bytes), or
// a file the account can read.
func TestGAP2436SystemHealLeavesWhatItMustNotRemove(t *testing.T) {
	t.Run("folder passes the deny down", func(t *testing.T) {
		home, path, account := gap2436Place(t)
		gap2436Entry(t, filepath.Dir(path), account, windows.DENY_ACCESS, windows.GENERIC_READ, windows.OBJECT_INHERIT_ACE)
		gap2436RequireNotRemoved(t, home, path, account, "")
	})
	t.Run("other bytes", func(t *testing.T) {
		home, path, account := gap2436Place(t)
		if err := os.WriteFile(path, []byte("{\"hooks\":{}}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ownAs(t, path, account)
		gap2436Entry(t, path, account, windows.DENY_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
		gap2436RequireNotRemoved(t, home, path, account, "")
	})
	t.Run("readable", func(t *testing.T) {
		home, path, account := gap2436Place(t)
		gap2436RequireNotRemoved(t, home, path, account, "")
	})
}

// A link anywhere above the file stops the removal: SYSTEM never deletes
// through it. The hooks folder itself as a junction is refused as a reparse
// point; a junction higher up (.copilot) is caught by the final path.
func TestGAP2436SystemHealRefusesALinkAboveTheFile(t *testing.T) {
	for name, tc := range map[string]struct {
		up      int
		wantErr string
	}{
		"hooks folder is a junction":      {1, "is a reparse point"},
		"a folder above it is a junction": {2, "through a link"},
	} {
		t.Run(name, func(t *testing.T) {
			home, path, account := gap2436Place(t)
			linked := path
			for i := 0; i < tc.up; i++ {
				linked = filepath.Dir(linked)
			}
			target := filepath.Join(gap2436LongPath(t, t.TempDir()), filepath.Base(linked))
			if err := os.Rename(linked, target); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", linked, target).CombinedOutput(); err != nil {
				t.Fatalf("mklink /J: %v %s", err, out)
			}
			t.Cleanup(func() { _ = os.Remove(linked) })
			rel, err := filepath.Rel(linked, path)
			if err != nil {
				t.Fatal(err)
			}
			moved := filepath.Join(target, rel)
			gap2436Entry(t, moved, account, windows.DENY_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
			gap2436RequireNotRemoved(t, home, moved, account, tc.wantErr)
		})
	}
}

func gap2436RequireNotRemoved(t *testing.T, home, path string, account *windows.SID, wantErr string) {
	t.Helper()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := HealCopilotVSCodeUserFileAccess(gap2436HealRequest(home), account)
	if len(removed) != 0 {
		t.Fatalf("heal removed %v", removed)
	}
	switch {
	case wantErr == "" && err != nil:
		t.Fatalf("heal: %v", err)
	case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
		t.Fatalf("heal: err %v, want %q", err, wantErr)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("the file was removed or replaced: %v", err)
	}
}
