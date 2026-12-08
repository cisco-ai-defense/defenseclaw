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
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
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
	files      shieldTestFiles
}

// shieldTestFiles models the host's agent files: each path its own file on
// device 8:1 unless ids names it; mounts are the mount roots.
type shieldTestFiles struct {
	ids    map[string]shirudo.FileID
	mounts map[string]bool
}

func (f *shieldTestFiles) Identity(file string) (shirudo.FileID, error) {
	if id, ok := f.ids[file]; ok {
		return id, nil
	}
	h := fnv.New64a()
	h.Write([]byte(file))
	return shirudo.FileID{Dev: 8<<20 | 1, Ino: h.Sum64() | 1}, nil
}

func (f *shieldTestFiles) MountRoot(file string) (bool, error) { return f.mounts[file], nil }

func newShieldTestHost(t *testing.T, block string) *shieldTestHost {
	t.Helper()
	// The plan reads homes by their real path: on macOS t.TempDir() is
	// below /var, a link to /private/var, so a fake keyed by the link
	// spelling would never be asked.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &shieldTestHost{testHost: newTestHost(t, "linux"), home: home}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: kernelTestConfig(t, h.testHost, block, true)}))
	writeHostFile(t, h.testHost, h.env.Layout.ManifestPath, "targets:\n  - user: dcr-std1\n    connector: claudecode\n")
	h.installs = []kernelpolicy.Install{{UID: 1001, Connector: "claudecode", Native: []string{filepath.Join(h.home, ".local/bin/claude")}}}
	oldTrust, oldLookup, oldInstalls, oldWrite := shieldTrust, shieldLookup, shieldInstalls, shieldWrite
	oldFiles, oldRulesTrusted := shieldFiles, shieldRulesTrusted
	t.Cleanup(func() {
		shieldTrust, shieldLookup, shieldInstalls, shieldWrite = oldTrust, oldLookup, oldInstalls, oldWrite
		shieldFiles, shieldRulesTrusted = oldFiles, oldRulesTrusted
	})
	shieldFiles = func() shirudo.PlanFiles { return &h.files }
	shieldRulesTrusted = func(string) bool { return true }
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

// A home that is the root of its own mount is refused with its name, and
// nothing is written.
func TestShieldPolicyRefusesAMountRootHome(t *testing.T) {
	h := newShieldTestHost(t, "    mode: enforce\n"+shieldBothControls)
	h.files.mounts = map[string]bool{h.home: true}
	rep := h.shieldPolicy("/srv/defenseclaw-shield", false)
	if rep.OK || h.wrote != nil || len(rep.Errors) != 1 ||
		!strings.Contains(rep.Errors[0].Message, "home "+h.home+" is the root of its own mount") {
		t.Fatalf("ok %v wrote %v errors %+v", rep.OK, h.wrote != nil, rep.Errors)
	}
	// Benign twin: the folder of homes as its own mount plans as before.
	h.files.mounts = map[string]bool{filepath.Dir(h.home): true}
	if rep := h.shieldPolicy("/srv/defenseclaw-shield", false); !rep.OK || h.wrote == nil {
		t.Fatalf("a separate home partition: %+v", rep.Errors)
	}
}

// kernel status and verify compare the installed rule table to the host:
// a current build is quiet; an agent update (a new file the resolver finds),
// a replaced planned file and a home that became a mount root are one
// shirudo_plan_stale problem with the fix.
func TestShirudoPlanStale(t *testing.T) {
	h := newShieldTestHost(t, "    mode: enforce\n"+shieldBothControls)
	var rules []byte
	shieldWrite = func(_ string, policy shirudo.Policy) error {
		var err error
		rules, err = shirudo.EncodeRuleTable(policy)
		return err
	}
	if rep := h.shieldPolicy("/srv/defenseclaw-shield", false); !rep.OK || rules == nil {
		t.Fatalf("shield-policy: %+v", rep.Errors)
	}
	writeHostFile(t, h.testHost, shirudo.RulesPath, string(rules))
	if got := h.env.shirudoPlanStale(); len(got) != 0 {
		t.Fatalf("a current build is stale: %v", got)
	}
	claude := h.installs[0].Native[0]
	updated := filepath.Join(h.home, ".local/share/claude/versions/2.1.4")
	h.installs = append(h.installs, kernelpolicy.Install{UID: 1001, Connector: "claudecode", Native: []string{updated}})
	h.files.ids = map[string]shirudo.FileID{claude: {Dev: 8<<20 | 1, Ino: 7}}
	h.files.mounts = map[string]bool{h.home: true}
	got := strings.Join(h.env.shirudoPlanStale(), "\n")
	for _, want := range []string{"agent file " + claude + " was replaced", "agent file " + updated + " is not in the shield's policy",
		"home " + h.home + " is now the root of its own mount"} {
		if !strings.Contains(got, want) {
			t.Errorf("stale reasons lack %q:\n%s", want, got)
		}
	}

	status := shirudoStatusFixture(t, "status-shield.json")
	h.env.ShirudoStatus = func(context.Context) (shirudo.Status, error) { return status, nil }
	target := h.env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "enforce"})
	if target == nil || len(target.Stale) == 0 {
		t.Fatalf("a loaded shield read no stale reasons: %+v", target)
	}
	var codes []string
	for _, f := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true, Shirudo: target,
		Intent: tetragonIntent{Key: "enterprise.kernel", Backend: "shirudo", Mode: "enforce", Configured: "enforce"}}) {
		if f.Problem {
			codes = append(codes, f.Code)
		}
	}
	if !slices.Contains(codes, shirudo.ReasonPlanStale) {
		t.Fatalf("problems %v lack %s", codes, shirudo.ReasonPlanStale)
	}
	if message := tetragonMessage(shirudo.ReasonPlanStale, tetragonFacts{Detail: target.Stale[0]}); !strings.Contains(message, "shield-policy") {
		t.Fatalf("the finding does not say how to fix it: %s", message)
	}

	// A loaded shield whose export file DefenseClaw reads does not exist.
	exportMissing := func(target *shirudoTarget) bool {
		for _, f := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true, Shirudo: target,
			Intent: tetragonIntent{Key: "enterprise.kernel", Backend: "shirudo", Mode: "enforce", Configured: "enforce"}}) {
			if f.Code == shirudo.ReasonExportMissing && f.Problem {
				return true
			}
		}
		return false
	}
	if !target.ExportMissing || !exportMissing(target) || target.ExportWhy != "the file does not exist" {
		t.Fatalf("no export file: %+v", target)
	}
	// An export file without a snapshot of the shield's map (empty, or
	// other maps only) carries none of its records either.
	other := `{"schema":1,"upatch":"other-upatch","map":"dc_events","time_unix_nano":"1","entries":0,"events":[]}` + "\n"
	ours := `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"2","entries":0,"events":[]}` + "\n"
	for content, missing := range map[string]bool{"": true, other: true, other + ours: false, ours + other: false} {
		writeHostFile(t, h.testHost, shirudo.ExportPath, content)
		target := h.env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "enforce"})
		if target.ExportMissing != missing || exportMissing(target) != missing ||
			(missing && target.ExportWhy != "the file holds no snapshot of the shield's map") {
			t.Fatalf("export %q: %+v, want missing %v", content, target, missing)
		}
	}
	// An export file the helper does not trust carries none either.
	shieldRulesTrusted = func(path string) bool { return path != h.env.P(shirudo.ExportPath) }
	if target := h.env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "enforce"}); !target.ExportMissing ||
		!exportMissing(target) || !strings.Contains(target.ExportWhy, "not root-owned") {
		t.Fatalf("an untrusted export file: %+v", target)
	}
	// Below an untrusted folder the finding is the same whether or not the
	// file exists: it does not tell what that folder holds.
	exportDir := filepath.Dir(h.env.P(shirudo.ExportPath))
	shieldRulesTrusted = func(path string) bool { return !strings.HasPrefix(path, exportDir) }
	for _, remove := range []bool{false, true} {
		if remove {
			if err := os.Remove(h.env.P(shirudo.ExportPath)); err != nil {
				t.Fatal(err)
			}
		}
		target := h.env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "enforce"})
		if !target.ExportMissing || !strings.Contains(target.ExportWhy, "not root-owned") {
			t.Fatalf("an export below an untrusted folder (removed %v): %+v", remove, target)
		}
	}
	shieldRulesTrusted = func(string) bool { return true }

	// No shield loaded: no stale read.
	h.env.ShirudoStatus = func(context.Context) (shirudo.Status, error) { return shirudoStatusFixture(t, "status-ok.json"), nil }
	if target := h.env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "enforce"}); target == nil || target.Stale != nil {
		t.Fatalf("no shield: %+v", target)
	}
}
