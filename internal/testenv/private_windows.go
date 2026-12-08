// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package testenv

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func AssertPrivateFile(t testing.TB, path string) {
	t.Helper()
	assertPrivateDACL(t, path)
}

func AssertPrivateDirectory(t testing.TB, path string) {
	t.Helper()
	assertPrivateDACL(t, path)
}

// processLocalAppData is the account's real LocalAppData, read once when the
// test binary starts. SetHome and tests that stand in for another profile
// redirect LOCALAPPDATA to a folder that does not exist yet; a private
// directory is still made beneath the real one.
var processLocalAppData = os.Getenv("LOCALAPPDATA")

// PrivateTempDir creates a disposable directory beneath LocalAppData rather
// than the shared Windows Temp tree, whose inherited ACL intentionally grants
// the test runner service account write access. It uses the LocalAppData the
// process started with, so it works after SetHome has redirected the
// environment.
func PrivateTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(processLocalAppData, "DefenseClaw-test-")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("canonicalize private temp dir %s: %v", dir, err)
	}
	dir = canonical
	t.Cleanup(func() {
		// Windows can retain a short-lived image-section handle after a test
		// process exits. Retry the cleanup briefly so a just-executed fixture
		// does not turn successful connector behavior into a teardown failure.
		deadline := time.Now().Add(2 * time.Second)
		var cleanupErr error
		for {
			cleanupErr = os.RemoveAll(dir)
			if cleanupErr == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if cleanupErr != nil {
			t.Errorf("remove private temp dir %s: %v", dir, cleanupErr)
		}
	})
	protectNewPrivateDirectory(t, dir)
	return dir
}

// PrivateSubdir creates fixture children whose owner remains the test user
// even when an elevated token would otherwise assign the Administrators
// group as their owner. Existing children must already be private.
func PrivateSubdir(t *testing.T, root string, names ...string) string {
	t.Helper()
	if err := safefile.ValidatePrivateDirectory(root); err != nil {
		t.Fatalf("private fixture root: %v", err)
	}
	dir := root
	for _, name := range names {
		if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
			t.Fatal("invalid private fixture component")
		}
		dir = filepath.Join(dir, name)
		if err := os.Mkdir(dir, 0o700); os.IsExist(err) {
			if err := safefile.ValidatePrivateDirectory(dir); err != nil {
				t.Fatalf("existing private fixture directory: %v", err)
			}
			continue
		} else if err != nil {
			t.Fatalf("create private fixture directory: %v", err)
		}
		protectNewPrivateDirectory(t, dir)
	}
	return dir
}

func protectNewPrivateDirectory(t *testing.T, dir string) {
	t.Helper()
	// Some Windows CI images assign new objects to the Administrators group.
	// This helper handles only a directory it just created for the fixture.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		t.Fatalf("current token user: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("inspect private temp dir owner: %v", err)
	}
	if sd == nil {
		t.Fatal("private temp dir has no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatalf("read private temp dir owner: %v", err)
	}
	// Rewriting even the same owner requires WRITE_OWNER. A normal user may
	// own this directory and still intentionally lack that explicit right.
	if owner == nil || !owner.Equals(user.User.Sid) {
		if err := windows.SetNamedSecurityInfo(
			dir,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION,
			user.User.Sid,
			nil,
			nil,
			nil,
		); err != nil {
			t.Fatalf("own private temp dir: %v", err)
		}
	}
	if err := safefile.ProtectDirectory(dir); err != nil {
		t.Fatalf("protect private temp dir: %v", err)
	}
}

func assertPrivateDACL(t testing.TB, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("inspect private path %s DACL: %v", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("private path %s has no DACL: %v", path, err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("current token user: %v", err)
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("inspect private path %s ACE %d: %v", path, i, err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		trusted := sid.Equals(user.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinCreatorOwnerRightsSid)
		writeLike := ace.Mask&(windows.GENERIC_ALL|windows.GENERIC_WRITE|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.FILE_WRITE_EA|windows.FILE_WRITE_ATTRIBUTES) != 0
		if writeLike && !trusted {
			t.Fatalf("private path %s grants write-like mask 0x%x to %s", path, uint32(ace.Mask), sid)
		}
	}
}

// TraversableTempDir is a fresh test directory. Windows has no POSIX
// search bit on the folders above it, so the temporary folder qualifies as
// it is (see the non-Windows TraversableTempDir).
func TraversableTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// PrivateDir creates path, which must not exist yet, as a directory owned by
// the test user with a private DACL. Unlike PrivateSubdir its parent may be
// an ordinary test directory, so a test can put a private fixture beside
// deliberately public ones.
func PrivateDir(t *testing.T, path string) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("create private fixture directory: %v", err)
	}
	protectNewPrivateDirectory(t, path)
	return path
}
