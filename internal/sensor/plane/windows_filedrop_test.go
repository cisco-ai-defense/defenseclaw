// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package plane

import (
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsFileDropScopeUsesOnlyConfiguredFixedDriveRoots(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	drive := filepath.VolumeName(home) + `\`
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil || windows.GetDriveType(name) != windows.DRIVE_FIXED {
		t.Skip("test directory is not on a fixed Windows drive")
	}
	want, ok := AuditFileDropPath(home)
	if !ok {
		t.Fatalf("test directory is not a plain Windows drive path: %q", home)
	}
	homes := []string{home, home + `\`, drive, `\\server\share\home`, home + `\..\outside`}
	if got := windowsFileDropRoots(homes); !slices.Equal(got, []string{want}) {
		t.Fatalf("scope roots = %q, want %q", got, want)
	}
	source := NewSource(homes).(*windowsSource)
	if source.fileDropAccess {
		t.Fatal("default Plane C enabled file-drop audit evidence")
	}
	source.EnableFileDropAccess()
	if !source.fileDropAccess {
		t.Fatal("explicit opt-in did not select file-drop audit evidence")
	}
}
