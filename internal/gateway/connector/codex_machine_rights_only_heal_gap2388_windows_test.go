//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"golang.org/x/sys/windows"
)

// codexRightsOnlyFixture publishes the managed Codex machine policy under
// temporary roots, grants BUILTIN\Users write on requirements.toml (the
// GAP-2388 icacls) and puts a stream on it, and pins the standalone scope.
// heal records each RightsOnlyHeal and publishes it when its record is the
// file's digest (the generic rules are pinned in the managed package).
func codexRightsOnlyFixture(t *testing.T) (WindowsCodexMachineRequirementsOptions, *[]managed.RightsOnlyHeal) {
	t.Helper()
	opts := newWindowsCodexMachineGuardFixtureForTest(t, nil)
	if _, err := ReconcileWindowsCodexMachineRequirements(opts); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if out, err := exec.Command("icacls", opts.RequirementsPath, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	if err := os.WriteFile(opts.RequirementsPath+":dropped", []byte("stream"), 0o600); err != nil {
		t.Fatalf("write a stream: %v", err)
	}
	standalone, leaf, heal := windowsCodexRightsOnlyStandalone, windowsCodexRightsOnlyLeafDrift, windowsCodexRightsOnlyHeal
	t.Cleanup(func() {
		windowsCodexRightsOnlyStandalone, windowsCodexRightsOnlyLeafDrift, windowsCodexRightsOnlyHeal = standalone, leaf, heal
	})
	windowsCodexRightsOnlyStandalone = func() bool { return true }
	windowsCodexRightsOnlyLeafDrift = func(path, _ string) *managed.UntrustedPrincipalError {
		return &managed.UntrustedPrincipalError{Path: path, SID: "S-1-5-32-545"}
	}
	var calls []managed.RightsOnlyHeal
	windowsCodexRightsOnlyHeal = func(h managed.RightsOnlyHeal) (bool, error) {
		calls = append(calls, h)
		data, err := os.ReadFile(h.Path)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != h.Record {
			return false, managed.ErrRightsOnlyContentDrift
		}
		return true, h.Publish(data)
	}
	return opts, &calls
}

func codexFileIDForTest(t *testing.T, path string) uint64 {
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

// rel-1-0-10 GAP-2388: a Users write grant on DefenseClaw's requirements.toml
// whose bytes are the ownership postimage is healed: the same bytes come back
// as a new file with the administrator-only descriptor, without the stream
// or the grant of the old one.
func TestGAP2388CodexRequirementsRightsOnlyDriftIsHealed(t *testing.T) {
	opts, calls := codexRightsOnlyFixture(t)
	before, err := os.ReadFile(opts.RequirementsPath)
	if err != nil {
		t.Fatal(err)
	}
	id := codexFileIDForTest(t, opts.RequirementsPath)
	healed, err := HealWindowsCodexRequirementsRightsOnlyDrift(opts.OwnershipPath)
	if err != nil || !healed || len(*calls) != 1 {
		t.Fatalf("heal = %v %v (calls %d), want healed", healed, err, len(*calls))
	}
	sum := sha256.Sum256(before)
	if got := (*calls)[0]; got.Record != hex.EncodeToString(sum[:]) || !sameWindowsCodexMachinePath(got.Path, opts.RequirementsPath) {
		t.Fatalf("heal record %q for %s, want the ownership postimage for %s", got.Record, got.Path, opts.RequirementsPath)
	}
	after, err := os.ReadFile(opts.RequirementsPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("bytes after the heal changed: %v", err)
	}
	if codexFileIDForTest(t, opts.RequirementsPath) == id {
		t.Fatal("the heal re-stamped the old object; it must publish a new one")
	}
	if _, err := os.Stat(opts.RequirementsPath + ":dropped"); err == nil {
		t.Fatal("the old object's stream came along with the heal")
	}
	sd, err := windows.GetNamedSecurityInfo(opts.RequirementsPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if drift, err := windowsCodexMachineFileDrift(opts.RequirementsPath); err != nil || !drift.Canonical {
		t.Fatalf("descriptor after the heal %s: drift %+v %v", sd.String(), drift, err)
	}
	if _, err := VerifyWindowsCodexMachineRequirements(opts); err != nil {
		t.Fatalf("verify after the heal: %v", err)
	}
}

// A pending transaction, Secure Client, and a file with no leaf drift are
// never healed; the heal is not asked.
func TestGAP2388CodexRequirementsRightsOnlyHealRefusals(t *testing.T) {
	t.Run("pending transaction", func(t *testing.T) {
		opts, calls := codexRightsOnlyFixture(t)
		raw, err := os.ReadFile(opts.OwnershipPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["pending"] = true
		raw, err = json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(opts.OwnershipPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if healed, err := HealWindowsCodexRequirementsRightsOnlyDrift(opts.OwnershipPath); healed || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want no heal while a transaction is pending", healed, err, len(*calls))
		}
	})
	t.Run("secure client", func(t *testing.T) {
		opts, calls := codexRightsOnlyFixture(t)
		windowsCodexRightsOnlyStandalone = func() bool { return false }
		if healed, err := HealWindowsCodexRequirementsRightsOnlyDrift(opts.OwnershipPath); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want nothing on Secure Client", healed, err, len(*calls))
		}
	})
	t.Run("no leaf drift", func(t *testing.T) {
		opts, calls := codexRightsOnlyFixture(t)
		windowsCodexRightsOnlyLeafDrift = func(string, string) *managed.UntrustedPrincipalError { return nil }
		if healed, err := HealWindowsCodexRequirementsRightsOnlyDrift(opts.OwnershipPath); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want nothing", healed, err, len(*calls))
		}
	})
	t.Run("noncanonical ownership path", func(t *testing.T) {
		opts, calls := codexRightsOnlyFixture(t)
		if healed, err := HealWindowsCodexRequirementsRightsOnlyDrift(strings.TrimSuffix(opts.OwnershipPath, ".json") + ".txt"); healed || err == nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want a refusal", healed, err, len(*calls))
		}
	})
}
