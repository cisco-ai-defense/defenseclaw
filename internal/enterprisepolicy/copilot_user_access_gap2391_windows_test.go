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

// gap2391Deny adds an explicit deny-read entry for Guests (an account this
// test does not run as), as icacls /deny <user>:(R) adds one for the user.
func gap2391Deny(t *testing.T, path string) {
	t.Helper()
	gap2391DenyWith(t, path, windows.NO_INHERITANCE)
}

func gap2391DenyWith(t *testing.T, path string, inheritance uint32) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	guests, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(guests),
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

// gap2391Protect turns inheritance off and keeps only explicit entries for
// SYSTEM, Administrators and this account, as icacls /inheritance:r with
// grants does.
func gap2391Protect(t *testing.T, path string) {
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
	for name, change := range map[string]func(*testing.T, string){"deny": gap2391Deny, "protected": gap2391Protect} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if result := gap2391Ensure(t, home, false); !result.HookFileOK {
				t.Fatalf("placement: %+v", result)
			}
			path := CopilotVSCodeLocalHookFilePath(home)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); !file {
				t.Fatal("status: the placed file is not in place")
			}
			change(t, path)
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

// gap2391CurrentUser is the SID of the account the test runs as.
func gap2391CurrentUser(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

// gap2391DenyFor adds a deny-read entry for sid on path with inheritance,
// and restores the access list when the test ends (before t.TempDir's
// cleanup, which needs to list the folder).
func gap2391DenyFor(t *testing.T, path string, sid *windows.SID, inheritance uint32) {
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
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.DENY_ACCESS,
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

func gap2391Readable(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && len(data) > 0
}

// The guardian writes the file as the user (Windows impersonation), so the
// user's own icacls <file> /deny <user>:(R) made every repair fail on the
// read before the write. The account that cannot read the file now writes
// it again, and can read the new file.
func TestGAP2391OwnDenyReadIsHealedByTheAccount(t *testing.T) {
	home := t.TempDir()
	if result := gap2391Ensure(t, home, false); !result.HookFileOK {
		t.Fatalf("placement: %+v", result)
	}
	path := CopilotVSCodeLocalHookFilePath(home)
	gap2391DenyFor(t, path, gap2391CurrentUser(t), windows.NO_INHERITANCE)
	if gap2391Readable(path) {
		t.Fatal("the deny entry did not take read away")
	}
	result := gap2391Ensure(t, home, false)
	if !result.HookFileOK || !slices.Contains(result.Changed, path) {
		t.Fatalf("heal: %+v", result)
	}
	if !gap2391Readable(path) {
		t.Fatal("the healed file cannot be read")
	}
	if again := gap2391Ensure(t, home, false); len(again.Changed) != 0 || !again.HookFileOK {
		t.Fatalf("second pass %+v, want the heal to converge", again)
	}
}

// A deny-read the folder passes down (icacls <hooks folder> /deny
// <user>:(OI)(R), or (OI)(IO)(R) for its files only) comes back on any new file: verify and the guardian name
// it, and no pass writes the file again (no rewrite loop), whether the pass
// can read the file (SYSTEM: a deny for another account) or not (the
// account itself).
func TestGAP2391InheritedDenyIsReportedNotRewritten(t *testing.T) {
	guests, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatal(err)
	}
	type denied struct {
		sid         *windows.SID
		inheritance uint32
	}
	for name, deny := range map[string]denied{
		"other account": {guests, windows.OBJECT_INHERIT_ACE},
		// Files only: the folder stays listable, as the test reads it.
		"this account": {gap2391CurrentUser(t), windows.OBJECT_INHERIT_ACE | windows.INHERIT_ONLY_ACE},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if result := gap2391Ensure(t, home, false); !result.HookFileOK {
				t.Fatalf("placement: %+v", result)
			}
			path := CopilotVSCodeLocalHookFilePath(home)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			gap2391DenyFor(t, filepath.Dir(path), deny.sid, deny.inheritance)
			if name == "this account" && gap2391Readable(path) {
				t.Fatal("the folder's deny entry did not take read away")
			}
			for _, dryRun := range []bool{true, false, false} {
				result, err := EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
					Home: home, GOOS: "windows", HookBinary: gap2391HookBinary, HookFile: true, DryRun: dryRun,
				})
				if err == nil || !strings.Contains(err.Error(), "passes down") {
					t.Fatalf("dry run %t: err %v, want the folder's deny named", dryRun, err)
				}
				if result.HookFileOK || len(result.Changed) != 0 || len(result.Removed) != 0 {
					t.Fatalf("dry run %t: %+v, want the file left alone", dryRun, result)
				}
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("the file was written again: %v", err)
			}
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2391HookBinary); file && name == "other account" {
				t.Fatal("status says the file is in place under an inherited deny-read")
			}
		})
	}
}
