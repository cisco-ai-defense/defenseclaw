// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// rel-1-0-10:GAP-2142 (GAP-1799 follow-up): a setup-mode apply cleared the
// whole SetupRan record, so setup 0.1.9 -> prerequisite -> setup 0.1.9 ->
// setup 0.1.6 applied 0.1.6 although the account's gateway database was
// still the one 0.1.9 migrated and its daemon had not written an install
// record of its own yet. An entry now stays until that account has its own
// install record again (accountsAboveSetupPin reads that record first).
func TestGAP2142SetupRanStaysUntilTheAccountWritesItsOwnInstallRecord(t *testing.T) {
	setup := func(version string) map[string]any {
		return map[string]any{"install": "setup", "driver": "docker", "version": version}
	}
	h := newOSHost(t, "linux")
	requireOK(t, h.ensure(sandboxConfig(t, "linux", true, setup(openshell.InstallerVersion))))
	h.installTarballFiles(t, h.alice, openshell.InstallerVersion)
	gap1781AccountDB(t, h, h.alice)
	requireOK(t, h.ensure(sandboxConfig(t, "linux", true, map[string]any{"install": "prerequisite", "driver": "docker"})))
	// Back to setup at the same release: nothing to refuse, and alice's
	// daemon has not installed it again yet.
	requireOK(t, h.ensure(sandboxConfig(t, "linux", true, setup(openshell.InstallerVersion))))
	uid := strconv.Itoa(h.alice.UID)
	if got := h.env.loadOpenShellState().SetupRan[uid]; got != openshell.InstallerVersion {
		t.Fatalf("SetupRan[%s] = %q after the setup apply, want %s kept until %s writes an install record", uid, got, openshell.InstallerVersion, h.alice.Name)
	}

	r := h.ensure(sandboxConfig(t, "linux", true, setup(openshell.SupportedMin)))
	all := fmt.Sprint(r.Errors, r.Warnings)
	if r.OK || !strings.Contains(all, h.alice.Name+" (OpenShell "+openshell.InstallerVersion+")") {
		t.Fatalf("setup %s -> prerequisite -> setup %s -> setup %s is not refused for %s: %+v",
			openshell.InstallerVersion, openshell.InstallerVersion, openshell.SupportedMin, h.alice.Name, r)
	}

	// Once alice's own install record names a release at or below the pin,
	// that record decides: the kept entry refuses nothing.
	h.installTarballFiles(t, h.alice, openshell.SupportedMin)
	requireOK(t, h.ensure(sandboxConfig(t, "linux", true, setup(openshell.SupportedMin))))
}

// pruneSetupRan drops only the entries of accounts that have an install
// record of their own (that record decides for them).
func TestGAP2142PruneSetupRanDropsOnlyAccountsWithTheirOwnRecord(t *testing.T) {
	h := newOSHost(t, "linux")
	h.installTarballFiles(t, h.alice, openshell.InstallerVersion)
	alice, other := strconv.Itoa(h.alice.UID), strconv.Itoa(h.alice.UID+4242)
	state := &openshellState{SetupRan: map[string]string{alice: openshell.InstallerVersion, other: openshell.InstallerVersion}}
	(&lifecycle{env: h.env}).pruneSetupRan(context.Background(), state)
	if _, ok := state.SetupRan[alice]; ok {
		t.Errorf("SetupRan keeps %s, whose install record now decides", h.alice.Name)
	}
	if state.SetupRan[other] != openshell.InstallerVersion {
		t.Errorf("SetupRan %v dropped an account with no install record of its own", state.SetupRan)
	}
}
