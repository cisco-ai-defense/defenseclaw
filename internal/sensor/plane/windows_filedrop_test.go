// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package plane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsFileDropScopeUsesOnlyConfiguredFixedDriveRoots(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	home := filepath.Join(parent, "AuditHome")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(home) + `\`
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil || windows.GetDriveType(name) != windows.DRIVE_FIXED {
		t.Skip("test directory is not on a fixed Windows drive")
	}
	want, ok := AuditFileDropPath(home)
	if !ok {
		t.Fatalf("test directory is not a plain Windows drive path: %q", home)
	}
	homes := []string{home, home + `\`, drive, `\\server\share\home`, home + `\..\outside`, filepath.Join(parent, "missing")}
	got, unresolved := windowsFileDropRoots(homes)
	if len(got) != 1 || !strings.EqualFold(got[0], want) || !unresolved {
		t.Fatalf("scope roots = %q, unresolved = %t, want %q and a missing-home result", got, unresolved, want)
	}
	t.Run("audited spelling", func(t *testing.T) {
		cased := filepath.Join(parent, "audithome")
		if _, err := os.Stat(cased); os.IsNotExist(err) {
			t.Skip("fixture parent uses case-sensitive names")
		} else if err != nil {
			t.Fatal(err)
		}
		canonical, unresolved := windowsFileDropRoots([]string{cased, home})
		if !slices.Equal(canonical, got) || unresolved || filepath.Base(canonical[0]) != "AuditHome" {
			t.Fatalf("scope roots = %q, unresolved = %t, want the directory's audited spelling %q", canonical, unresolved, got)
		}
	})
	source := NewSource(homes).(*windowsSource)
	if source.fileDropAccess {
		t.Fatal("default Plane C enabled file-drop audit evidence")
	}
	source.EnableFileDropAccess()
	if !source.fileDropAccess {
		t.Fatal("explicit opt-in did not select file-drop audit evidence")
	}
}
