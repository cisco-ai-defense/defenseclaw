// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// On a Shirudo backend verify reports the agent shield as status does: the
// running code, a stale build and a missing export fail or pass as checks,
// and the Tetragon checks (Tetragon installed, users anchored) are skipped,
// because the helper opens no Tetragon session there. A Tetragon host keeps
// its checks unchanged.
func TestVerifyOnAShirudoBackendChecksTheShield(t *testing.T) {
	shirudoIn := func(target *shirudoTarget) tetragonInputs {
		in := readyInputs("enforce")
		in.Intent.Backend = config.KernelBackendShirudo
		in.Shirudo = target
		return in
	}
	stale := &shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json"),
		Stale:         []string{"agent file /home/u/.local/bin/claude was replaced (an update or a reinstall)"},
		ExportMissing: true, ExportWhy: "the file does not exist"}
	rep := tetragonReadiness(shirudoIn(stale), "enforce", tetragonProbes{}, readinessNow)
	if rep.Backend != config.KernelBackendShirudo || rep.Ready {
		t.Fatalf("backend %q ready %v", rep.Backend, rep.Ready)
	}
	for id, want := range map[string]string{"kernel_backend_shirudo": checkPass, "shirudo_plan_stale": checkFail,
		"shirudo_export_missing": checkFail, checkTetragonInstalled: checkSkip, checkAgents: checkSkip} {
		if got := readinessCheck(t, rep, id); got.Status != want {
			t.Errorf("%s = %s %q, want %s", id, got.Status, got.Message, want)
		}
	}
	if got := readinessCheck(t, rep, "shirudo_plan_stale"); !strings.Contains(got.Message, "was replaced") {
		t.Errorf("stale check does not name the replaced file: %q", got.Message)
	}
	text := readinessText(t, rep)
	if !strings.Contains(text, "Shirudo agent shield readiness for enforce") || strings.Contains(text, "Tetragon is not installed") ||
		!strings.Contains(text, "shirudo_plan_stale") {
		t.Fatalf("verify text:\n%s", text)
	}
	clean := tetragonReadiness(shirudoIn(&shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json")}), "enforce", tetragonProbes{}, readinessNow)
	if !clean.Ready {
		t.Fatalf("a loaded, current shield is not ready: %+v", clean.Checks)
	}
	if unloaded := tetragonReadiness(shirudoIn(&shirudoTarget{Status: shirudoStatusFixture(t, "status-ok.json")}), "enforce", tetragonProbes{}, readinessNow); unloaded.Ready ||
		readinessCheck(t, unloaded, "shirudo_shield_not_loaded").Status != checkFail {
		t.Fatalf("an unloaded shield: ready %v", unloaded.Ready)
	}
	tetragon := tetragonReadiness(readyInputs("enforce"), "enforce", readyProbes, readinessNow)
	if tetragon.Backend != "" || len(tetragon.Checks) != len(tetragonCheckIDs) || len(tetragon.ShirudoChecks) != 0 {
		t.Fatalf("Tetragon host: backend %q, %d checks", tetragon.Backend, len(tetragon.Checks))
	}
}

// readinessCheck is the check or Shirudo check with that id.
func readinessCheck(t *testing.T, rep *TetragonReadiness, id string) TetragonCheck {
	t.Helper()
	for _, check := range append(append([]TetragonCheck{}, rep.Checks...), rep.ShirudoChecks...) {
		if check.ID == id {
			return check
		}
	}
	t.Fatalf("no check %s in %+v %+v", id, rep.Checks, rep.ShirudoChecks)
	return TetragonCheck{}
}
