//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"golang.org/x/sys/windows"
)

// claudeRightsOnlyFixture installs the Claude Code drop-in, pins the
// standalone scope and grants BUILTIN\Users write on the drop-in (the
// GAP-2388 icacls). The heal seam records each call and publishes when the
// record is the file's digest (the generic rules are pinned in managed).
func claudeRightsOnlyFixture(t *testing.T) (string, []byte, *[]managed.RightsOnlyHeal) {
	t.Helper()
	requireGAP633Elevated(t)
	fixture := newWindowsManagedInstallFixture(t, map[string]interface{}{"allowManagedHooksOnly": true})
	if _, err := Install(context.Background(), windowsManagedInstallOptions(fixture)); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(fixture.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	identity, standalone, refuses := windowsEnterpriseMutationIdentityCheck, windowsEnterpriseStandaloneProcess,
		windowsManagedPolicySelfHealRefusesContentDrift
	leaf, heal := windowsClaudeRightsOnlyLeafDrift, windowsClaudeRightsOnlyHeal
	t.Cleanup(func() {
		windowsEnterpriseMutationIdentityCheck, windowsEnterpriseStandaloneProcess = identity, standalone
		windowsManagedPolicySelfHealRefusesContentDrift = refuses
		windowsClaudeRightsOnlyLeafDrift, windowsClaudeRightsOnlyHeal = leaf, heal
	})
	windowsEnterpriseMutationIdentityCheck = func() error { return errWindowsEnterpriseNotLocalSystem }
	windowsEnterpriseStandaloneProcess = func() bool { return true }
	windowsManagedPolicySelfHealRefusesContentDrift = func() bool { return true }
	windowsClaudeRightsOnlyLeafDrift = func(path, _ string) *managed.UntrustedPrincipalError {
		return &managed.UntrustedPrincipalError{Path: path, SID: "S-1-5-32-545"}
	}
	var calls []managed.RightsOnlyHeal
	windowsClaudeRightsOnlyHeal = func(h managed.RightsOnlyHeal) (bool, error) {
		calls = append(calls, h)
		data, err := os.ReadFile(h.Path)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != strings.TrimPrefix(h.Record, "sha256:") {
			return false, managed.ErrRightsOnlyContentDrift
		}
		return true, h.Publish(data)
	}
	if out, err := exec.Command("icacls", fixture.policyPath, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	if windowsManagedPolicyFileTrustCheck(fixture.policyPath) == nil {
		t.Fatal("the drop-in with a Users write grant passed its trust check")
	}
	return fixture.policyPath, original, &calls
}

func claudeFileIDForTest(t *testing.T, path string) uint64 {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info); err != nil {
		t.Fatal(err)
	}
	return uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
}

// rel-1-0-10 GAP-2388: a Users write grant on DefenseClaw's own drop-in whose
// bytes are the ones its ownership record keeps is healed with a new object
// under the drop-in's descriptor.
func TestGAP2388ClaudeDropInRightsOnlyDriftIsHealed(t *testing.T) {
	path, original, calls := claudeRightsOnlyFixture(t)
	id := claudeFileIDForTest(t, path)
	healed, err := HealWindowsClaudeManagedPolicyRightsOnlyDrift()
	if err != nil || !healed || len(*calls) != 1 {
		t.Fatalf("heal = %v %v (calls %d), want healed", healed, err, len(*calls))
	}
	if got := (*calls)[0].Record; got != windowsManagedPolicyDigest(original) {
		t.Fatalf("heal record %q, want the ownership record's digest", got)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("bytes after the heal changed: %v", err)
	}
	if claudeFileIDForTest(t, path) == id {
		t.Fatal("the heal re-stamped the old object; it must publish a new one")
	}
	if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
		t.Fatalf("trust check after the heal: %v", err)
	}
	if err := validateWindowsManagedMachineFileDescriptor(path, true); err != nil {
		t.Fatalf("descriptor after the heal: %v", err)
	}
}

// Changed bytes keep the refusal (RestoreWindowsClaudeManagedPolicyDrift owns
// content drift), and Secure Client never runs the heal.
func TestGAP2388ClaudeDropInRightsOnlyHealRefusals(t *testing.T) {
	t.Run("content drift", func(t *testing.T) {
		path, original, calls := claudeRightsOnlyFixture(t)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write([]byte(" "))
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		healed, err := HealWindowsClaudeManagedPolicyRightsOnlyDrift()
		if healed || err == nil || len(*calls) != 1 {
			t.Fatalf("heal = %v %v (calls %d), want the content drift refusal", healed, err, len(*calls))
		}
		if got, _ := os.ReadFile(path); bytes.Equal(got, original) {
			t.Fatal("the changed drop-in was put back by the rights-only heal")
		}
	})
	t.Run("secure client", func(t *testing.T) {
		_, _, calls := claudeRightsOnlyFixture(t)
		windowsEnterpriseStandaloneProcess = func() bool { return false }
		if healed, err := HealWindowsClaudeManagedPolicyRightsOnlyDrift(); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want nothing on Secure Client", healed, err, len(*calls))
		}
	})
}
