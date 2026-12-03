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
	"os"
	"path"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
)

// GAP-2419: an edited or deleted Claude Code version floor drop-in was taken
// as the administrator's own file: the guardian never healed it, and repair
// pinned the edited view as trusted, so `{}` removed the floor with verify
// green. The drop-in DefenseClaw recorded is its whole, like the hook
// drop-in: the guardian lists every change and ensure and repair put
// DefenseClaw's floor back, with no transaction.
func TestGAP2419GuardianPutsBackTheClaudeVersionFloor(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			floor := claudeVersionFloorDropIn
			if goos == "darwin" {
				floor = path.Join("/Library/Application Support/ClaudeCode/managed-settings.d", enterprisepolicy.ClaudeVersionFloorDropInName)
			}
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
			if got := h.read(floor); got != wantClaudeVersionFloor {
				t.Fatalf("floor drop-in = %q", got)
			}
			if got := h.env.TamperedFiles(); len(got) != 0 {
				t.Fatalf("a fresh install reports tampered files: %v", got)
			}
			for _, tamper := range []struct {
				name  string
				apply func() error
			}{
				{"emptied", func() error { return os.WriteFile(h.env.P(floor), []byte("{}"), 0o644) }},
				{"lowered", func() error {
					return os.WriteFile(h.env.P(floor), []byte(`{"requiredMinimumVersion": "1.0.0"}`), 0o644)
				}},
				{"deleted", func() error { return os.Remove(h.env.P(floor)) }},
			} {
				if err := tamper.apply(); err != nil {
					t.Fatal(err)
				}
				if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{floor}) {
					t.Fatalf("%s: the guardian check found %v, want %s", tamper.name, got, floor)
				}
				calls := len(h.services.calls)
				ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
				requireOK(t, ensure)
				if h.read(floor) != wantClaudeVersionFloor || ensure.Noop {
					t.Fatalf("%s: ensure did not put the floor back (noop=%v changes=%v): %q", tamper.name, ensure.Noop, ensure.Changes, h.read(floor))
				}
				for _, call := range h.services.calls[calls:] {
					if strings.HasPrefix(call, "stop ") || strings.HasPrefix(call, "restart ") {
						t.Fatalf("%s: the restore ran a transaction (%s)", tamper.name, call)
					}
				}
				if left := h.env.TamperedFiles(); len(left) != 0 {
					t.Fatalf("%s: still tampered after ensure: %v", tamper.name, left)
				}
			}
			// repair never takes an edited floor as the trusted view.
			if err := os.WriteFile(h.env.P(floor), []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			requireOK(t, h.run(Options{Action: ActionRepair}))
			if h.read(floor) != wantClaudeVersionFloor {
				t.Fatalf("repair kept the edited floor: %q", h.read(floor))
			}
			if verify := h.run(Options{Action: ActionVerify}); hasWarning(verify, codeClaudeVersionFloorMissing) {
				t.Fatalf("verify after repair: %+v", verify.Warnings)
			}
		})
	}
}

// The benign twin: an administrator's own value in the base managed
// settings still withdraws DefenseClaw's floor, and nothing is then listed
// as tampered.
func TestGAP2419AdministratorFloorElsewhereStillWithdrawsDefenseClaws(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	base := "/etc/claude-code/managed-settings.json"
	if err := os.WriteFile(h.env.P(base), []byte("{\"requiredMinimumVersion\": \"2.1.300\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure}))
	if exists(h.env.P(claudeVersionFloorDropIn)) {
		t.Fatal("DefenseClaw's floor must be withdrawn once the administrator sets the key")
	}
	if got := h.env.TamperedFiles(); len(got) != 0 {
		t.Fatalf("a withdrawn floor is listed as tampered: %v", got)
	}
	if h.read(base) != "{\"requiredMinimumVersion\": \"2.1.300\"}\n" {
		t.Fatal("the administrator's file must be untouched")
	}
}
