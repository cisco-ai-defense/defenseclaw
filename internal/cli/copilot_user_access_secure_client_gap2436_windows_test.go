// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"golang.org/x/sys/windows"
)

const gap2436SecureClientHookBinary = `C:\Program Files\Cisco\DefenseClaw\bin\hooks\0123456789abcdef\defenseclaw-hook.exe`

// gap2436CopilotHome is a new home (its long path) with DefenseClaw's Copilot
// Local hook file placed in it. With owner set, as in enterprisepolicy's
// GAP-2436 tests, the home is a new folder outside every user profile, the
// account gets read and write on it, passed down to what is created in it,
// and owns the placed file (the account's own file in production).
func gap2436CopilotHome(t *testing.T, owner *windows.SID) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if owner != nil {
		root := os.Getenv("SystemDrive")
		if root == "" {
			root = "C:"
		}
		var err error
		if dir, err = os.MkdirTemp(root+`\`, "dc-gap2436-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(name, &buffer[0], uint32(len(buffer)))
	if err != nil || int(n) >= len(buffer) {
		t.Fatalf("long path of %s: %v", dir, err)
	}
	home := windows.UTF16ToString(buffer[:n])
	if owner != nil {
		gap2436MergeEntry(t, home, owner, windows.GRANT_ACCESS, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.GENERIC_EXECUTE,
			windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	}
	result, err := enterprisepolicy.EnsureCopilotVSCodeUser(enterprisepolicy.CopilotVSCodeUserRequest{
		Home: home, GOOS: "windows", HookBinary: gap2436SecureClientHookBinary, HookFile: true,
	})
	if err != nil || !result.HookFileOK {
		t.Fatalf("placement: %+v %v", result, err)
	}
	path := enterprisepolicy.CopilotVSCodeLocalHookFilePath(home)
	if owner != nil {
		setWindowsShippedRulePacksTestOwner(t, path, owner)
	}
	return home, path
}

// gap2436UnreadableCopilotHome places DefenseClaw's Copilot Local hook file
// in a new home and denies its read to the current account, the change the
// standalone access rule reports and its LocalSystem half heals. It returns
// home, the file and the account.
func gap2436UnreadableCopilotHome(t *testing.T) (string, string, *windows.SID) {
	t.Helper()
	home, path := gap2436CopilotHome(t, nil)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	account, err := user.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	gap2436MergeEntry(t, path, account, windows.DENY_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
	return home, path, account
}

// gap2436MergeEntry merges one entry into path's access list and puts the
// old list back when the test ends.
func gap2436MergeEntry(t *testing.T, path string, sid *windows.SID, mode windows.ACCESS_MODE, rights windows.ACCESS_MASK, inheritance uint32) {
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

// rel-1-0-10 GAP-2436, FIXLEAD112 ruling: the Copilot file access rule and
// its LocalSystem heal leave Secure Client behavior unchanged. On a Secure
// Client config the heal resolves nothing and removes nothing, and the row's
// verify reads nothing in the home, for the same unreadable file that the
// standalone profile reports and heals (the control below).
func TestGAP2436SecureClientCopilotUserAccessUnchanged(t *testing.T) {
	previousCfg, previousOptions := cfg, enterpriseHookWindowsGuardianOptions
	t.Cleanup(func() { cfg, enterpriseHookWindowsGuardianOptions = previousCfg, previousOptions })
	enterpriseHookWindowsGuardianOptions = windowsStandaloneGuardianOptions
	cfg = secureClientCopilotTestConfig("copilot")
	if !cfg.SecureClientIntegration() || cfg.StandaloneEnterprise() {
		t.Fatal("the test config must resolve to the Secure Client profile")
	}

	home, path, account := gap2436UnreadableCopilotHome(t)
	removed, err := windowsCopilotVSCodeUserAccessHeal(home, account)
	if err != nil || len(removed) != 0 {
		t.Fatalf("Secure Client heal: removed %v err %v, want nothing", removed, err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("Secure Client heal touched the file: %v", err)
	}
	if err := windowsCopilotVSCodeUserAccepting(home, true, false, false, ""); err != nil {
		t.Fatalf("Secure Client verify read the home: %v", err)
	}
	if err := windowsCopilotVSCodeUserAccepting(home, false, false, false, ""); err != nil {
		t.Fatalf("Secure Client row wrote the home: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("Secure Client row touched the file: %v", err)
	}

	// Control: the standalone profile reports the same file and acts on it.
	standalone := enterprisepolicy.Options{GOOS: "windows", HookBinary: gap2436SecureClientHookBinary}
	enterpriseHookWindowsGuardianOptions = func() (enterprisepolicy.Options, []string, bool, error) {
		return standalone, []string{"copilot"}, true, nil
	}
	if err := windowsCopilotVSCodeUserFilesAccepting(standalone, home, true, false, false, ""); err == nil {
		t.Fatal("control: standalone verify passed a file the account cannot read")
	}
	// The heal acts on the file. The test token is itself the account denied
	// the read, so its open of the file is refused, by name; nothing else may
	// stop it.
	removed, err = windowsCopilotVSCodeUserAccessHeal(home, account)
	if len(removed) != 0 || err == nil || !strings.Contains(err.Error(), path) ||
		!strings.Contains(strings.ToLower(err.Error()), "access denied") {
		t.Fatalf("control: standalone heal removed %v err %v, want the denied open of %s", removed, err, path)
	}
	// An elevated token, as the guardian's LocalSystem one, removes the file
	// when the account denied the read is another one (here LocalService).
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Log("control: the removal half needs an elevated token; this run checked the denied open only")
		return
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	other, otherPath := gap2436CopilotHome(t, service)
	gap2436MergeEntry(t, otherPath, service, windows.DENY_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE)
	removed, err = windowsCopilotVSCodeUserAccessHeal(other, service)
	if err != nil || !slices.Equal(removed, []string{otherPath}) {
		t.Fatalf("control: standalone heal removed %v err %v, want %s", removed, err, otherPath)
	}
	if _, err := os.Lstat(otherPath); !os.IsNotExist(err) {
		t.Fatalf("control: the file is still there: %v", err)
	}
}
