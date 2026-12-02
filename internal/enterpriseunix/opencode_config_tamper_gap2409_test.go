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
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
)

func openCodeManagedConfigFor(goos string) string {
	if goos == "darwin" {
		return "/Library/Application Support/opencode/opencode.json"
	}
	return "/etc/opencode/opencode.json"
}

// GAP-2409: an administrator-level edit, delete or chmod of the managed
// OpenCode config that took DefenseClaw's plugin entry out stayed so, with
// OpenCode unguarded for every account, until an administrator ran repair,
// while the Copilot and Claude Code drop-ins were put back within seconds.
// The hook guardian now lists it and the config-apply job's ensure puts
// DefenseClaw's entry back with no transaction, keeping the administrator's
// own entries as repair does. A mode or owner change is the same check on
// a real host (the trusted read refuses the file); the test host skips
// those trust checks, so the live run covers it.
func TestGAP2409GuardianPutsBackTheManagedOpenCodeConfig(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "opencode", "claudecode")}))
			config := openCodeManagedConfigFor(goos)
			pluginDir := filepath.Dir(enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout))
			want := h.read(config)
			if !strings.Contains(want, `"`+pluginDir+`"`) {
				t.Fatalf("install did not publish the OpenCode entry:\n%s", want)
			}
			if got := h.env.TamperedFiles(); len(got) != 0 {
				t.Fatalf("a fresh install reports tampered files: %v", got)
			}
			for _, tamper := range []struct {
				name  string
				apply func() error
				kept  string
			}{
				{"replaced", func() error {
					return os.WriteFile(h.env.P(config), []byte(`{"plugin": ["/opt/acme/opencode-audit"]}`), 0o644)
				}, "/opt/acme/opencode-audit"},
				{"emptied", func() error { return os.WriteFile(h.env.P(config), []byte(`{}`), 0o644) }, ""},
				{"deleted", func() error { return os.Remove(h.env.P(config)) }, ""},
				{"second entry", func() error {
					return os.WriteFile(h.env.P(config), []byte(`{"plugin": ["`+pluginDir+`", "`+pluginDir+`"]}`), 0o644)
				}, ""},
			} {
				if err := tamper.apply(); err != nil {
					t.Fatal(err)
				}
				if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{config}) {
					t.Fatalf("%s: the guardian check found %v, want %s", tamper.name, got, config)
				}
				calls := len(h.services.calls)
				ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
				requireOK(t, ensure)
				got := h.read(config)
				if ensure.Noop || !strings.Contains(got, `"`+pluginDir+`"`) || strings.Count(got, `"`+pluginDir+`"`) != 1 {
					t.Fatalf("%s: ensure did not put DefenseClaw's entry back (noop=%v changes=%v):\n%s", tamper.name, ensure.Noop, ensure.Changes, got)
				}
				if tamper.kept != "" && !strings.Contains(got, tamper.kept) {
					t.Fatalf("%s: ensure dropped the administrator's own entry:\n%s", tamper.name, got)
				}
				if mode := h.mode(config); mode != 0o644 {
					t.Fatalf("%s: mode after ensure %04o, want 0644", tamper.name, mode)
				}
				for _, call := range h.services.calls[calls:] {
					// An administrator entry left in the file is a new input
					// the runtime descriptor records, which the transaction
					// applies as for any administrator edit.
					if tamper.kept == "" && strings.HasPrefix(call, "stop ") || strings.HasPrefix(call, "restart ") {
						t.Fatalf("%s: the restore ran a transaction (%s); changes=%v warnings=%+v", tamper.name, call, ensure.Changes, ensure.Warnings)
					}
				}
				if left := h.env.TamperedFiles(); len(left) != 0 {
					t.Fatalf("%s: still tampered after ensure: %v", tamper.name, left)
				}
				if err := os.WriteFile(h.env.P(config), []byte(want), 0o644); err != nil {
					t.Fatal(err)
				}
				requireOK(t, h.run(Options{Action: ActionEnsure, Reason: "path"}))
			}
		})
	}
}

// The benign twin: an administrator's own entry or key added beside
// DefenseClaw's entry is the administrator's edit, which the guardian does
// not undo (verify reports the changed view; ensure and repair keep it).
func TestGAP2409GuardianLeavesAnAdministratorEditOfOpenCodeAlone(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "opencode", "claudecode")}))
			config := openCodeManagedConfigFor(goos)
			pluginDir := filepath.Dir(enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout))
			edited := `{"autoupdate": false, "plugin": ["/opt/acme/opencode-audit", "` + pluginDir + `"]}`
			if err := os.WriteFile(h.env.P(config), []byte(edited), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := h.env.TamperedFiles(); len(got) != 0 {
				t.Fatalf("an administrator edit that keeps DefenseClaw's entry is listed as tampered: %v", got)
			}
			// A file that does not parse is the administrator's to fix:
			// ensure never rewrites it, so the guardian does not retry it.
			if err := os.WriteFile(h.env.P(config), []byte(`{"plugin": [`), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := h.env.TamperedFiles(); len(got) != 0 {
				t.Fatalf("an unparseable OpenCode config is listed as tampered: %v", got)
			}
		})
	}
}
