//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const gap2391HookBinary = `C:\Program Files\Cisco\DefenseClaw\bin\hooks\0123456789abcdef\defenseclaw-hook.exe`

func gap2391Ensure(t *testing.T, home string, dryRun bool) CopilotVSCodeUserResult {
	t.Helper()
	result, err := EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
		Home: home, GOOS: "windows", HookBinary: gap2391HookBinary, HookFile: true, DryRun: dryRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// gap2391Account makes LocalService the account whose read is checked (in
// production the file's owner, the account the guardian writes it as) and
// lets it read what home holds, so a test that runs as one user can take the
// read away from "the account" and still write the file itself (GAP-2436:
// the check asks Windows, for that account, not a match of entries).
func gap2391Account(t *testing.T, home string) *windows.SID {
	t.Helper()
	account, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	previous := userFileAccount
	userFileAccount = func(string, *windows.SID) *windows.SID { return account }
	t.Cleanup(func() { userFileAccount = previous })
	gap2391EntryFor(t, home, account, windows.GRANT_ACCESS, windows.GENERIC_READ|windows.GENERIC_EXECUTE,
		windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	return account
}

// gap2391Deny adds an explicit deny-read entry for the account on path, as
// icacls /deny <user>:(R) does for the user.
func gap2391Deny(t *testing.T, path string, account *windows.SID) {
	t.Helper()
	gap2391DenyFor(t, path, account, windows.NO_INHERITANCE)
}

// gap2391Protect turns inheritance off and keeps only explicit entries for
// SYSTEM, Administrators and the user the test runs as, as icacls
// /inheritance:r with grants does: the account loses its read.
func gap2391Protect(t *testing.T, path string, _ *windows.SID) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// rel-1-0-10 GAP-2391: a user's icacls change that takes read away from the
// Copilot Local hook file (an explicit deny, or inheritance removed) left
// current content, so the guardian saw nothing to fix and status said the
// file was in place. Both are drift: status reports the file and the
// guardian writes it again with the folder's entries.
func TestGAP2391CopilotLocalHookFileAccessChangeIsDriftAndHealed(t *testing.T) {
	for name, change := range map[string]func(*testing.T, string, *windows.SID){"deny": gap2391Deny, "protected": gap2391Protect} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			account := gap2391Account(t, home)
			if result := gap2391Ensure(t, home, false); !result.HookFileOK {
				t.Fatalf("placement: %+v", result)
			}
			path := CopilotVSCodeLocalHookFilePath(home)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); !file {
				t.Fatal("status: the placed file is not in place")
			}
			change(t, path, account)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); file {
				t.Fatalf("%s: status says the file is in place", name)
			}
			if result := gap2391Ensure(t, home, true); !slices.Contains(result.Changed, path) {
				t.Fatalf("%s: verify %+v, want the file to change", name, result)
			}
			result := gap2391Ensure(t, home, false)
			if !result.HookFileOK || !slices.Contains(result.Changed, path) {
				t.Fatalf("%s: heal %+v", name, result)
			}
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); !file {
				t.Fatalf("%s: status after the heal: not in place", name)
			}
			if again := gap2391Ensure(t, home, false); len(again.Changed) != 0 {
				t.Fatalf("%s: a second pass changed %v, want the heal to converge", name, again.Changed)
			}
		})
	}
}

// gap2391DenyFor adds a deny-read entry for sid on path with inheritance.
func gap2391DenyFor(t *testing.T, path string, sid *windows.SID, inheritance uint32) {
	t.Helper()
	gap2391EntryFor(t, path, sid, windows.DENY_ACCESS, windows.GENERIC_READ, inheritance)
}

// gap2391EntryFor merges one entry for sid into path's access list, and
// restores the list when the test ends (before t.TempDir's cleanup, which
// needs to list the folder).
func gap2391EntryFor(t *testing.T, path string, sid *windows.SID, mode windows.ACCESS_MODE, rights windows.ACCESS_MASK, inheritance uint32) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, old, nil)
	})
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: rights,
		AccessMode:        mode,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// A deny-read the folder passes down (icacls <hooks folder> /deny
// <user>:(OI)(R), or (OI)(IO)(R) for its files only) comes back on any new
// file: verify and the guardian name it, and no pass writes the file again
// (no rewrite loop).
func TestGAP2391InheritedDenyIsReportedNotRewritten(t *testing.T) {
	for name, inheritance := range map[string]uint32{
		"folder and files": windows.OBJECT_INHERIT_ACE,
		"files only":       windows.OBJECT_INHERIT_ACE | windows.INHERIT_ONLY_ACE,
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			account := gap2391Account(t, home)
			if result := gap2391Ensure(t, home, false); !result.HookFileOK {
				t.Fatalf("placement: %+v", result)
			}
			path := CopilotVSCodeLocalHookFilePath(home)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			gap2391DenyFor(t, filepath.Dir(path), account, inheritance)
			gap2391RequireReportedNotRewritten(t, home, path, before)
		})
	}
}

// gap2391RequireReportedNotRewritten checks that a folder-level loss of the
// account's read is named by verify and the guardian, and that no pass
// writes the file again.
func gap2391RequireReportedNotRewritten(t *testing.T, home, path string, before os.FileInfo) {
	t.Helper()
	for _, dryRun := range []bool{true, false, false} {
		result, err := EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
			Home: home, GOOS: "windows", HookBinary: gap2391HookBinary, HookFile: true, DryRun: dryRun,
		})
		if err == nil || !strings.Contains(err.Error(), "passes down") {
			t.Fatalf("dry run %t: err %v, want the folder named", dryRun, err)
		}
		if result.HookFileOK || len(result.Changed) != 0 || len(result.Removed) != 0 {
			t.Fatalf("dry run %t: %+v, want the file left alone", dryRun, result)
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("the file was written again: %v", err)
	}
	if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); file {
		t.Fatal("status says the file is in place though the account cannot read it")
	}
}

// A deny for another account, on the file or passed down by the folder,
// leaves the account's read alone: it is no drift, and the account's row
// (and so Setup) does not fail for it.
func TestGAP2391DenyForAnotherAccountIsNoDrift(t *testing.T) {
	home := t.TempDir()
	gap2391Account(t, home)
	if result := gap2391Ensure(t, home, false); !result.HookFileOK {
		t.Fatalf("placement: %+v", result)
	}
	other, err := windows.CreateWellKnownSid(windows.WinNetworkServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	path := CopilotVSCodeLocalHookFilePath(home)
	gap2391DenyFor(t, path, other, windows.NO_INHERITANCE)
	gap2391DenyFor(t, filepath.Dir(path), other, windows.OBJECT_INHERIT_ACE)
	for _, dryRun := range []bool{true, false} {
		if result := gap2391Ensure(t, home, dryRun); len(result.Changed) != 0 || (!dryRun && !result.HookFileOK) {
			t.Fatalf("dry run %t: %+v, want the file in place", dryRun, result)
		}
	}
	if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); !file {
		t.Fatal("status says a deny for another account takes the file away")
	}
}
