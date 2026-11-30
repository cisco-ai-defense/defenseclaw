//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"strings"
	"testing"
)

// TestGAP2383ReconcileDoesNotAdoptALineTheGuardianPutsBack: a line appended
// after DefenseClaw's hooks block of /etc/codex/requirements.toml is put back
// by the guardian, but enterprise macos reconcile run before the guardian's
// pass made it part of the published file, so the same edit was kept or
// reverted by timing. reconcile now puts back the published file over it,
// and still accepts an edit of the administrator's own part.
func TestGAP2383ReconcileDoesNotAdoptALineTheGuardianPutsBack(t *testing.T) {
	opts := testOptions(t)
	path := codexPath(t, opts)
	writeFile(t, path, adminCodexRequirements)
	mustReconcile(t, codexTarget{}, opts)
	published := readFile(t, path)
	adopt := opts
	adopt.AdoptAdministratorEdits = true

	writeFile(t, path, published+"# hm marker\n")
	if _, tampered := TamperedCodexRequirements(opts); !tampered {
		t.Fatal("the guardian check does not list the appended line")
	}
	state := mustReconcile(t, codexTarget{}, adopt)
	if got := readFile(t, path); got != published {
		t.Fatalf("reconcile adopted the appended line:\n%s", got)
	}
	found := false
	for _, detail := range state.Details {
		found = found || strings.Contains(detail, "did not accept the edit")
	}
	if !found {
		t.Fatalf("reconcile did not say it refused the edit: %+v", state.Details)
	}
	if CodexRequirementsDrifted(opts) {
		t.Fatal("still drifted after reconcile")
	}

	writeFile(t, path, adminNote(published))
	mustReconcile(t, codexTarget{}, adopt)
	if !strings.Contains(readFile(t, path), "# administrator note\n") {
		t.Fatal("reconcile no longer accepts an edit of the administrator's part")
	}
}
