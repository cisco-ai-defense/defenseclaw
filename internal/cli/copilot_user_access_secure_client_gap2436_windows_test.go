// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"os"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"golang.org/x/sys/windows"
)

const gap2436SecureClientHookBinary = `C:\Program Files\Cisco\DefenseClaw\bin\hooks\0123456789abcdef\defenseclaw-hook.exe`

// gap2436UnreadableCopilotHome places DefenseClaw's Copilot Local hook file
// in a new home and denies its read to the current account, the change the
// standalone access rule reports and its LocalSystem half heals. It returns
// home, the file and the account.
func gap2436UnreadableCopilotHome(t *testing.T) (string, string, *windows.SID) {
	t.Helper()
	dir := t.TempDir()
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
	result, err := enterprisepolicy.EnsureCopilotVSCodeUser(enterprisepolicy.CopilotVSCodeUserRequest{
		Home: home, GOOS: "windows", HookBinary: gap2436SecureClientHookBinary, HookFile: true,
	})
	if err != nil || !result.HookFileOK {
		t.Fatalf("placement: %+v %v", result, err)
	}
	path := enterprisepolicy.CopilotVSCodeLocalHookFilePath(home)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	account, err := user.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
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
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(account),
		},
	}}, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	return home, path, account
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
	// The heal acts on the file: it removes it (the guardian's LocalSystem
	// token) or, for a token that is itself denied the read, fails to open
	// it. The heal is pinned in enterprisepolicy's tests with an account
	// other than the test's.
	removed, err = windowsCopilotVSCodeUserAccessHeal(home, account)
	if err == nil && !slices.Equal(removed, []string{path}) {
		t.Fatalf("control: standalone heal removed %v err %v, want it to act on %s", removed, err, path)
	}
}
