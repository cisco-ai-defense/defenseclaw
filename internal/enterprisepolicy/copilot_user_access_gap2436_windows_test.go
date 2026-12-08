//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The GAP-2436 tests model production: the Copilot file belongs to the
// account (its owner, here LocalService) and verify reads it as another,
// privileged principal (here the elevated test token). Making another
// principal the owner needs an elevated token (ownAs).

const gap2436HookBinary = `C:\Program Files\Cisco\DefenseClaw\bin\hooks\0123456789abcdef\defenseclaw-hook.exe`

func requireGAP2436Elevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated token: the file's owner is another account (SeRestorePrivilege)")
	}
}

func gap2436LocalService(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// gap2436Home is a new folder outside every user profile, so the account
// the check judges is the file's owner (in production the profile the home
// belongs to, which owns its files), not the profile of the test token.
func gap2436Home(t *testing.T) string {
	t.Helper()
	root := os.Getenv("SystemDrive")
	if root == "" {
		root = "C:"
	}
	dir, err := os.MkdirTemp(root+`\`, "dc-gap2436-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return gap2436LongPath(t, dir)
}

func gap2436LongPath(t *testing.T, path string) string {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(name, &buffer[0], uint32(len(buffer)))
	if err != nil || int(n) >= len(buffer) {
		t.Fatalf("long path of %s: %v", path, err)
	}
	return windows.UTF16ToString(buffer[:n])
}

// gap2436Entry merges one entry into path's access list and restores the
// list when the test ends.
func gap2436Entry(t *testing.T, path string, sid *windows.SID, mode windows.ACCESS_MODE, rights windows.ACCESS_MASK, inheritance uint32) {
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

// gap2436Place writes DefenseClaw's Local hook file in a new home the
// account can read, makes the account its owner, and returns home, the file
// and the account.
func gap2436Place(t *testing.T) (string, string, *windows.SID) {
	t.Helper()
	requireGAP2436Elevated(t)
	home := gap2436Home(t)
	account := gap2436LocalService(t)
	gap2436Entry(t, home, account, windows.GRANT_ACCESS, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.GENERIC_EXECUTE,
		windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	result, err := EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
		Home: home, GOOS: "windows", HookBinary: gap2436HookBinary, HookFile: true,
	})
	if err != nil || !result.HookFileOK {
		t.Fatalf("placement: %+v %v", result, err)
	}
	path := CopilotVSCodeLocalHookFilePath(home)
	ownAs(t, path, account)
	if file, _ := CopilotVSCodeUserState(home, "windows", gap2436HookBinary); !file {
		t.Fatal("status: the placed file is not in place")
	}
	return home, path, account
}

// rel-1-0-10 GAP-2436 (b): a deny of only FILE_READ_EA or only SYNCHRONIZE
// on the file takes the account's ordinary read open away (FILE_GENERIC_READ
// asks for both), but no entry matched the deny-read check, so status said
// the Copilot Local hook file was in place.
func TestGAP2436PartialDenyOnTheFileIsDrift(t *testing.T) {
	for name, rights := range map[string]windows.ACCESS_MASK{
		"read extended attributes": windows.FILE_READ_EA,
		"synchronize":              windows.SYNCHRONIZE,
	} {
		t.Run(name, func(t *testing.T) {
			home, path, account := gap2436Place(t)
			gap2436Entry(t, path, account, windows.DENY_ACCESS, rights, windows.NO_INHERITANCE)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2436HookBinary); file {
				t.Fatalf("status says the file is in place though the account cannot open it for reading (deny %s)", name)
			}
		})
	}
}

// rel-1-0-10 GAP-2436 (a): the folder above stops passing read down
// (icacls <hooks folder> /inheritance:r /grant:r SYSTEM:(OI)(F)): the file
// keeps only inherited entries that give the account nothing, with no deny
// and no protected list on it, and status said it was in place. It is the
// folder's doing, so verify names the folder and nothing writes the file
// again.
func TestGAP2436FolderThatStopsPassingReadIsReported(t *testing.T) {
	home, path, _ := gap2436Place(t)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Dir(path)
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, old, nil)
	})
	only, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := only.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if file, _ := CopilotVSCodeUserState(home, "windows", gap2436HookBinary); file {
		t.Fatal("status says the file is in place though its folder gives the account no read")
	}
	_, err = EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
		Home: home, GOOS: "windows", HookBinary: gap2436HookBinary, HookFile: true,
	})
	if err == nil || !strings.Contains(err.Error(), "passes down") {
		t.Fatalf("guardian pass: err %v, want the folder named", err)
	}
}

// Benign twins: changes that leave the account's read in place are no
// drift (no new "not current" row, so Setup does not fail for them).
func TestGAP2436ChangesThatKeepTheReadAreNoDrift(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, path string, account *windows.SID){
		"deny write only": func(t *testing.T, path string, account *windows.SID) {
			gap2436Entry(t, path, account, windows.DENY_ACCESS, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA, windows.NO_INHERITANCE)
		},
		"extra allow for another account": func(t *testing.T, path string, _ *windows.SID) {
			gap2436Entry(t, path, gap2436NetworkService(t), windows.GRANT_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
		},
		"deny read for another account": func(t *testing.T, path string, _ *windows.SID) {
			gap2436Entry(t, path, gap2436NetworkService(t), windows.DENY_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
		},
	} {
		t.Run(name, func(t *testing.T) {
			home, path, account := gap2436Place(t)
			change(t, path, account)
			if file, _ := CopilotVSCodeUserState(home, "windows", gap2436HookBinary); !file {
				t.Fatalf("status says the file is not in place after %s", name)
			}
		})
	}
}

func gap2436NetworkService(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(windows.WinNetworkServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}
