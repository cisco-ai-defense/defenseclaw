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
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// shieldTestHost is a Linux host whose config carries block (an
// enterprise.kernel block), with dcr-std1 enrolled for claudecode in the
// guardian manifest. Its seams record what the command resolved and wrote.
type shieldTestHost struct {
	*testHost
	home       string
	enrollment kernelpolicy.Enrollment
	installs   []kernelpolicy.Install
	trustErr   error
	writeErr   error
	trusted    []string
	wroteDir   string
	wrote      *shirudo.Policy
}

func newShieldTestHost(t *testing.T, block string) *shieldTestHost {
	t.Helper()
	h := &shieldTestHost{testHost: newTestHost(t, "linux"), home: t.TempDir()}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: kernelTestConfig(t, h.testHost, block, true)}))
	writeHostFile(t, h.testHost, h.env.Layout.ManifestPath, "targets:\n  - user: dcr-std1\n    connector: claudecode\n")
	h.installs = []kernelpolicy.Install{{UID: 1001, Connector: "claudecode", Native: []string{filepath.Join(h.home, ".local/bin/claude")}}}
	oldTrust, oldLookup, oldInstalls, oldWrite := shieldTrust, shieldLookup, shieldInstalls, shieldWrite
	t.Cleanup(func() {
		shieldTrust, shieldLookup, shieldInstalls, shieldWrite = oldTrust, oldLookup, oldInstalls, oldWrite
	})
	shieldTrust = func(path string) error {
		h.trusted = append(h.trusted, path)
		return h.trustErr
	}
	shieldLookup = func(name string) (int, string, error) {
		if name == "dcr-std1" {
			return 1001, h.home, nil
		}
		return 0, "", errors.New("unknown user " + name)
	}
	shieldInstalls = func(_ kernelpolicy.FS, enrollment kernelpolicy.Enrollment, _ kernelpolicy.ResolveOptions) []kernelpolicy.Install {
		h.enrollment = enrollment
		return h.installs
	}
	shieldWrite = func(dir string, policy shirudo.Policy) error {
		h.wroteDir, h.wrote = dir, &policy
		return h.writeErr
	}
	return h
}

func (h *shieldTestHost) shieldPolicy(out string, observe bool) *TetragonReport {
	return RunTetragon(context.Background(), h.env, TetragonOptions{Action: TetragonActionShieldPolicy, Out: out, Observe: observe})
}

const shieldBothControls = "    controls: [" + kernel.ControlAgentHookConfigWrite + ", " + kernel.FamilyCredentialFileRead + "]\n"

// shield-policy builds the plan from the config's controls, the manifest's
// enrolled users and their agent installs, and writes it into --out; the
// mode is enforce only when the config enforces and --observe is not given.
func TestShieldPolicyWritesThisHostsPlan(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		observe    bool
		enforce    bool
	}{
		{"enforce", "enforce", false, true},
		{"enforce with --observe", "enforce", true, false},
		{"observe", "observe", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newShieldTestHost(t, "    mode: "+tc.mode+"\n"+shieldBothControls)
			rep := h.shieldPolicy("/srv/defenseclaw-shield", tc.observe)
			if !rep.OK || rep.ExitCode != 0 || len(rep.Errors) != 0 {
				t.Fatalf("ok %v exit %d errors %+v", rep.OK, rep.ExitCode, rep.Errors)
			}
			if h.wroteDir != "/srv/defenseclaw-shield" || h.wrote == nil {
				t.Fatalf("wrote %q %v", h.wroteDir, h.wrote)
			}
			if len(h.wrote.Agents) != 1 || len(h.wrote.Targets) == 0 {
				t.Fatalf("policy: %d agents, %d targets", len(h.wrote.Agents), len(h.wrote.Targets))
			}
			rules := map[uint16]bool{}
			for _, target := range h.wrote.Targets {
				rules[target.Rule] = true
				if target.Enforce != tc.enforce {
					t.Fatalf("target %+v: enforce %v, want %v", target, target.Enforce, tc.enforce)
				}
			}
			if !rules[shirudo.HookConfigWriteRule] || len(rules) < 2 {
				t.Fatalf("the policy does not carry both controls: rules %v", rules)
			}
			if len(h.enrollment.Rows) == 0 || h.enrollment.HomeOf(1001) != h.home {
				t.Fatalf("enrollment from the manifest: %+v", h.enrollment.Rows)
			}
			manifest := h.env.P(h.env.Layout.ManifestPath)
			if len(h.trusted) == 0 || h.trusted[0] != manifest {
				t.Fatalf("the manifest was not trust-checked first: %v", h.trusted)
			}
			want := "observe (records would-deny only)"
			if tc.enforce {
				want = "enforce;"
			}
			if len(rep.Changes) != 1 || !strings.Contains(rep.Changes[0], want) ||
				!strings.Contains(rep.Changes[0], shirudo.PolicyFilename) || !strings.Contains(rep.Changes[0], shirudo.RulesPath) {
				t.Fatalf("changes %q, want %q", rep.Changes, want)
			}
		})
	}
}

// Accounts on vendor machine policy are enrolled as the sensor helper
// enrolls them: from the eligible-accounts record, trust-checked like the
// manifest.
func TestShieldPolicyEnrollsMachinePolicyAccounts(t *testing.T) {
	h := newShieldTestHost(t, "    mode: observe\n"+shieldBothControls)
	other := t.TempDir()
	record := kernelpolicy.EligibleAccountsPath(h.env.Layout.ManifestPath)
	writeHostFile(t, h.testHost, record, `{"version":1,"accounts":[{"user":"dcr-std2","uid":1002,"home":"`+other+`"}]}`)
	if rep := h.shieldPolicy("/srv/defenseclaw-shield", false); !rep.OK {
		t.Fatalf("errors %+v", rep.Errors)
	}
	if h.enrollment.HomeOf(1002) != other {
		t.Fatalf("machine-policy account not enrolled: %+v", h.enrollment.Rows)
	}
	if len(h.trusted) != 2 || h.trusted[1] != h.env.P(record) {
		t.Fatalf("trust checks %v, want the manifest then %s", h.trusted, h.env.P(record))
	}
}

// Every refusal names its cause and writes nothing.
func TestShieldPolicyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, block, out string
		setup            func(*shieldTestHost)
		exit             int
		want             string
	}{
		{"no --out", shieldBothControls, "", nil, enterprisestatus.UnixExitInvalidArgs, "--out must name an absolute folder"},
		{"relative --out", shieldBothControls, "shield", nil, enterprisestatus.UnixExitInvalidArgs, "--out must name an absolute folder"},
		{"no control", "    mode: observe\n", "/srv/s", nil, enterprisestatus.UnixExitInvalidArgs, "turns on no kernel control"},
		{"untrusted manifest", shieldBothControls, "/srv/s", func(h *shieldTestHost) { h.trustErr = errors.New("group-writable") },
			enterprisestatus.UnixExitFailure, "read the guardian manifest: group-writable"},
		{"no trusted agent", shieldBothControls, "/srv/s", func(h *shieldTestHost) { h.installs[0].Native = nil },
			enterprisestatus.UnixExitFailure, "build the shield policy: shirudo: no selected native CLI install to anchor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newShieldTestHost(t, tc.block)
			if tc.setup != nil {
				tc.setup(h)
			}
			rep := h.shieldPolicy(tc.out, false)
			if rep.OK || rep.ExitCode != tc.exit || len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0].Message, tc.want) {
				t.Fatalf("exit %d errors %+v, want %d %q", rep.ExitCode, rep.Errors, tc.exit, tc.want)
			}
			if h.wrote != nil {
				t.Fatalf("a refused run wrote %+v", h.wrote)
			}
		})
	}
	t.Run("write fails", func(t *testing.T) {
		h := newShieldTestHost(t, shieldBothControls)
		h.writeErr = errors.New("plan output requires root")
		rep := h.shieldPolicy("/srv/s", false)
		if rep.OK || rep.ExitCode != enterprisestatus.UnixExitFailure || len(rep.Errors) != 1 ||
			!strings.Contains(rep.Errors[0].Message, "write the shield policy: plan output requires root") || len(rep.Changes) != 0 {
			t.Fatalf("exit %d errors %+v changes %v", rep.ExitCode, rep.Errors, rep.Changes)
		}
	})
}
