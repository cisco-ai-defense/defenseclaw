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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const codexRequirements = "/etc/codex/requirements.toml"

var claudeDropIn = "/etc/claude-code/managed-settings.d/" + enterprisepolicy.DefenseClawDropInName

func machinePolicyConfig(t *testing.T, h *testHost, connectors ...string) string {
	t.Helper()
	body := string(DefaultConfig(h.env.Layout)) + "  connectors:\n"
	for _, name := range connectors {
		body += "    " + name + ": {}\n"
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func descriptorConnectors(t *testing.T, h *testHost) []string {
	t.Helper()
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	return descriptor.MachinePolicyConnectors
}

func TestLifecyclePinsPublishedPolicyViewAndRepairsDrift(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	opts := enterprisepolicy.LayoutOptions(h.env.Layout, "", "")
	opts.Root, opts.SkipTrustChecks = h.env.Root, true
	assertPin := func() string {
		t.Helper()
		descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
		if err != nil {
			t.Fatal(err)
		}
		observed, err := enterprisepolicy.PolicyViewDigest(opts, "codex")
		if err != nil {
			t.Fatal(err)
		}
		if descriptor.PolicyViewDigests["codex"] != observed {
			t.Fatalf("descriptor policy pin %q does not match published %q", descriptor.PolicyViewDigests["codex"], observed)
		}
		return observed
	}
	pinned := assertPin()
	path := h.env.P(codexRequirements)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	changed, err := enterprisepolicy.PolicyViewDigest(opts, "codex")
	if err != nil || changed == pinned {
		t.Fatalf("policy drift kept the trusted pin: %q, %v", changed, err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure}))
	if after := assertPin(); after != pinned {
		t.Fatalf("repair changed the intended policy digest: %q, want %q", after, pinned)
	}
	// An administrator can add unrelated valid policy text without removing
	// the hook. Reconcile must publish a pin for those bytes after verifying
	// the current policy view, without needing a full ensure transaction.
	withNote := []byte(h.read(codexRequirements) + "\n# administrator note\n")
	if err := os.WriteFile(path, withNote, 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err = enterprisepolicy.PolicyViewDigest(opts, "codex")
	if err != nil || changed == pinned {
		t.Fatalf("admin policy edit kept the previous pin: %q, %v", changed, err)
	}
	status := h.run(Options{Action: ActionStatus})
	if status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status hid a policy-view mismatch while the hook refuses calls: %+v", status)
	}
	result := h.run(Options{Action: ActionReconcile})
	requireOK(t, result)
	if after := assertPin(); after == pinned {
		t.Fatalf("reconcile did not pin the updated policy view: %q", after)
	}
	record, err := h.env.loadDeployment()
	if err != nil {
		t.Fatal(err)
	}
	if record.Files[h.env.Layout.DescriptorPath] != sha256Bytes([]byte(h.read(h.env.Layout.DescriptorPath))) {
		t.Fatal("reconcile did not record the updated descriptor digest")
	}
	if status := h.run(Options{Action: ActionStatus}); hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status still reports a stale pin after reconcile: %+v", status.Warnings)
	}
	// A failed root-side policy verification must leave the old pin in
	// place, and reconcile must say that the managed hook still refuses.
	pinned = assertPin()
	if err := os.WriteFile(path, append(withNote, []byte("# second administrator note\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	h.env.MachinePolicy = &unverifiedPolicy{MachinePolicyManager: h.env.MachinePolicy}
	result = h.run(Options{Action: ActionReconcile})
	if !hasWarning(result, codeMachinePolicyIncomplete) || result.SecurityComplete {
		t.Fatalf("reconcile hid its stale policy pin: %+v", result)
	}
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	if descriptor.PolicyViewDigests["codex"] != pinned {
		t.Fatal("reconcile re-pinned a view that the root-side verifier rejected")
	}
	t.Run("administrator Claude policy and drop-in", func(t *testing.T) {
		h := newTestHost(t, "linux")
		requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
		opts := enterprisepolicy.LayoutOptions(h.env.Layout, "", "")
		opts.Root, opts.SkipTrustChecks = h.env.Root, true
		previous := ""
		for _, file := range []string{"/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-settings.d/40-admin.json"} {
			writeHostFile(t, h, file, `{"permissions":{"deny":["Bash(status)"]}}`)
			if got := h.run(Options{Action: ActionReconcile}); hasWarning(got, codeMachinePolicyIncomplete) {
				t.Fatalf("reconcile did not accept verified administrator policy %s: %+v", file, got.Warnings)
			}
			descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
			if err != nil {
				t.Fatal(err)
			}
			observed, err := enterprisepolicy.PolicyViewDigest(opts, "claudecode")
			if err != nil || observed == previous || descriptor.PolicyViewDigests["claudecode"] != observed {
				t.Fatalf("administrator policy %s was not pinned: observed %q, previous %q, descriptor %q, err %v", file, observed, previous, descriptor.PolicyViewDigests["claudecode"], err)
			}
			previous = observed
		}
	})
	t.Run("policy changes during root verification", func(t *testing.T) {
		h := newTestHost(t, "linux")
		requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
		descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
		if err != nil {
			t.Fatal(err)
		}
		pinned := descriptor.PolicyViewDigests["codex"]
		path := h.env.P(codexRequirements)
		original := h.read(codexRequirements)
		if err := os.WriteFile(path, []byte(original+"\n# first administrator edit\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		changing := &policyEditAfterVerify{
			MachinePolicyManager: h.env.MachinePolicy,
			path:                 path,
			data:                 []byte(original + "\n# second administrator edit\n"),
		}
		h.env.MachinePolicy = changing
		result := h.run(Options{Action: ActionReconcile})
		if !changing.edited || changing.editErr != nil {
			t.Fatalf("test policy change failed: edited=%v err=%v", changing.edited, changing.editErr)
		}
		if !hasWarning(result, codeMachinePolicyIncomplete) || result.SecurityComplete {
			t.Fatalf("reconcile hid a policy change during verification: warnings=%+v security_complete=%v", result.Warnings, result.SecurityComplete)
		}
		descriptor, err = managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
		if err != nil {
			t.Fatal(err)
		}
		if descriptor.PolicyViewDigests["codex"] != pinned {
			t.Fatal("reconcile pinned policy bytes that changed during root verification")
		}
	})
}

type unverifiedPolicy struct{ MachinePolicyManager }

func (p *unverifiedPolicy) Verify(*config.Config) (enterprisepolicy.Result, error) {
	return enterprisepolicy.Result{}, errors.New("root-side policy verification failed")
}

type policyEditAfterVerify struct {
	MachinePolicyManager
	path    string
	data    []byte
	edited  bool
	editErr error
}

func (p *policyEditAfterVerify) Verify(cfg *config.Config) (enterprisepolicy.Result, error) {
	result, err := p.MachinePolicyManager.Verify(cfg)
	p.edited = true
	p.editErr = os.WriteFile(p.path, p.data, 0o644)
	return result, err
}

func TestEnsureMigratesDescriptorWithoutPolicyPin(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.3"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	descriptorPath := h.env.Layout.DescriptorPath
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(descriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	descriptor.PolicyViewDigests = nil // previous release's on-disk descriptor
	data, err := managed.MarshalRuntimeDescriptor(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(descriptorPath), data, 0o644); err != nil {
		t.Fatal(err)
	}
	record, err := h.env.loadDeployment()
	if err != nil {
		t.Fatal(err)
	}
	record.Files[descriptorPath] = sha256Bytes(data)
	if err := h.env.saveDeployment(record); err != nil {
		t.Fatal(err)
	}
	status := h.run(Options{Action: ActionStatus})
	if status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status hid a legacy descriptor without a policy pin: %+v", status)
	}
	result := h.run(Options{Action: ActionEnsure})
	requireOK(t, result)
	if result.Noop {
		t.Fatal("ensure kept a legacy descriptor without a policy-view pin")
	}
	updated, err := managed.ParseRuntimeDescriptor([]byte(h.read(descriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	if updated.PolicyViewDigests["codex"] == "" {
		t.Fatal("ensure did not publish the policy-view pin")
	}
}

func TestDarwinPublishedPinDetectsPrivateManagedPreference(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	opts := enterprisepolicy.LayoutOptions(h.env.Layout, "", "")
	opts.Root, opts.SkipTrustChecks = h.env.Root, true
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := enterprisepolicy.PolicyViewDigest(opts, "codex")
	if err != nil || pinned == "" || descriptor.PolicyViewDigests["codex"] != pinned {
		t.Fatalf("macOS descriptor did not pin its published policy: %q, %v", pinned, err)
	}
	pref := h.env.P("/Library/Managed Preferences/com.openai.codex.plist")
	if err := os.MkdirAll(filepath.Dir(pref), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pref, []byte("private policy override"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := enterprisepolicy.PolicyViewDigest(opts, "codex")
	if err != nil || changed == pinned {
		t.Fatalf("macOS private preference kept the trusted policy digest: %q, %v", changed, err)
	}
	status := h.run(Options{Action: ActionStatus})
	if status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("macOS status hid a private policy source: %+v", status)
	}
}

func TestDarwinLifecyclePinsPerAccountPreferencesAndRepairsDrift(t *testing.T) {
	h := newTestHost(t, "darwin")
	write := func(account string) {
		t.Helper()
		path := h.env.P("/Library/Managed Preferences/" + account + "/com.openai.codex.plist")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("<?xml version=\"1.0\"?><plist><dict></dict></plist>"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("alice")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	getPins := func() map[string]string {
		t.Helper()
		descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
		if err != nil {
			t.Fatal(err)
		}
		return descriptor.PolicyViewUserSources["codex"]
	}
	if pins := getPins(); len(pins) != 1 || pins["alice"] == "" {
		t.Fatalf("install did not attest alice's preference: %+v", pins)
	}
	write("bob")
	status := h.run(Options{Action: ActionStatus})
	if status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status hid a new per-account source: %+v", status)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure}))
	if pins := getPins(); len(pins) != 2 || pins["bob"] == "" {
		t.Fatalf("ensure did not attest bob's preference: %+v", pins)
	}
}

func TestDarwinEnsureMigratesDescriptorWithoutPerAccountPins(t *testing.T) {
	h := newTestHost(t, "darwin")
	pref := h.env.P("/Library/Managed Preferences/alice/com.openai.codex.plist")
	if err := os.MkdirAll(filepath.Dir(pref), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pref, []byte("<?xml version=\"1.0\"?><plist><dict></dict></plist>"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.3"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	path := h.env.Layout.DescriptorPath
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(path)))
	if err != nil {
		t.Fatal(err)
	}
	descriptor.PolicyViewUserSources = nil // an older committed descriptor
	data, err := managed.MarshalRuntimeDescriptor(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(path), data, 0o644); err != nil {
		t.Fatal(err)
	}
	record, err := h.env.loadDeployment()
	if err != nil {
		t.Fatal(err)
	}
	record.Files[path] = sha256Bytes(data)
	if err := h.env.saveDeployment(record); err != nil {
		t.Fatal(err)
	}
	status := h.run(Options{Action: ActionStatus})
	if status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status hid missing per-account pins: %+v", status)
	}
	result := h.run(Options{Action: ActionEnsure})
	requireOK(t, result)
	if result.Noop {
		t.Fatal("ensure kept a descriptor without per-account pins")
	}
	updated, err := managed.ParseRuntimeDescriptor([]byte(h.read(path)))
	if err != nil || updated.PolicyViewUserSources["codex"]["alice"] == "" {
		t.Fatalf("ensure did not attest alice's preference: %+v, %v", updated, err)
	}
}

// One account entry in /Library/Managed Preferences that can not be pinned
// (here a folder where the plist should be, and an invalid account name)
// is reported for that account only: install and ensure succeed, the other
// accounts keep their pins, and ensure stays a no-op for it.
func TestDarwinUnpinnableAccountEntryDoesNotFailTheHost(t *testing.T) {
	h := newTestHost(t, "darwin")
	root := h.env.P("/Library/Managed Preferences")
	for _, dir := range []string{"alice", "bob/com.openai.codex.plist", `corp\dave`} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"alice/com.openai.codex.plist", `corp\dave/com.openai.codex.plist`} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("<?xml version=\"1.0\"?><plist><dict></dict></plist>"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	descriptor, err := managed.ParseRuntimeDescriptor([]byte(h.read(h.env.Layout.DescriptorPath)))
	if err != nil {
		t.Fatal(err)
	}
	if pins := descriptor.PolicyViewUserSources["codex"]; len(pins) != 1 || pins["alice"] == "" {
		t.Fatalf("pins = %v, want only alice", pins)
	}
	status := h.run(Options{Action: ActionStatus})
	if !hasWarningContaining(status, codeMachinePolicyIncomplete, "bob") || !hasWarningContaining(status, codeMachinePolicyIncomplete, "dave") {
		t.Fatalf("status did not name the unpinnable accounts: %+v", status.Warnings)
	}
	if hasWarningContaining(status, codeMachinePolicyIncomplete, "alice") {
		t.Fatalf("status blamed alice for another account's entry: %+v", status.Warnings)
	}
	result := h.run(Options{Action: ActionEnsure})
	requireOK(t, result)
	if !result.Noop {
		t.Fatalf("ensure is not a no-op for an entry no publish can pin: %+v", result.Changes)
	}
}

// An MDM agent that delivers the same preference bytes again (a new file,
// new times) changes nothing: status stays clean and no re-pin is needed.
func TestDarwinByteIdenticalPreferenceRewriteKeepsPins(t *testing.T) {
	h := newTestHost(t, "darwin")
	pref := h.env.P("/Library/Managed Preferences/alice/com.openai.codex.plist")
	content := []byte("<?xml version=\"1.0\"?><plist><dict></dict></plist>")
	if err := os.MkdirAll(filepath.Dir(pref), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pref, content, 0o600); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	if err := os.WriteFile(pref+".mdm", content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pref+".mdm", pref); err != nil {
		t.Fatal(err)
	}
	status := h.run(Options{Action: ActionStatus})
	if hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("a byte-identical rewrite was reported as policy drift: %+v", status.Warnings)
	}
	result := h.run(Options{Action: ActionEnsure})
	requireOK(t, result)
	if !result.Noop {
		t.Fatalf("a byte-identical rewrite needed a re-pin: %+v", result.Changes)
	}
}

// An administrator's valid policy edit is pinned by reconcile, which names
// the re-pinned connector in its result.
func TestReconcileReportsTheRepinnedPolicyView(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.4"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	if err := os.WriteFile(h.env.P(codexRequirements), []byte(h.read(codexRequirements)+"\n# administrator note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	result := h.run(Options{Action: ActionReconcile})
	reported := false
	for _, change := range result.Changes {
		reported = reported || strings.Contains(change, "pinned the verified vendor machine-policy view of codex")
	}
	if !reported || hasWarning(result, codeMachinePolicyIncomplete) {
		t.Fatalf("reconcile did not report its re-pin: changes %q warnings %+v", result.Changes, result.Warnings)
	}
}

func hasWarningContaining(result *enterprisestatus.Result, code, text string) bool {
	for _, warning := range result.Warnings {
		if warning.Code == code && strings.Contains(warning.Message, text) {
			return true
		}
	}
	return false
}

func TestHookBinaryIsTheMachinePolicyCommand(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		layout, err := managed.StandaloneLayoutFor(goos)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := path.Join(layout.BinDir, binHook), enterprisepolicy.HookBinaryPath(layout); got != want {
			t.Fatalf("%s: lifecycle installs %s, machine policy invokes %s", goos, got, want)
		}
		if !contains(requiredBinaries, binHook) {
			t.Fatalf("%s: the hook binary is not a required payload binary", goos)
		}
	}
}

func TestInstallPublishesMachinePolicyAndRecordsIt(t *testing.T) {
	h := newTestHost(t, "linux")
	r := h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode", "antigravity")})
	requireOK(t, r)
	hook := enterprisepolicy.HookBinaryPath(h.env.Layout)
	if !strings.Contains(h.read(codexRequirements), hook) {
		t.Fatalf("Codex requirements do not invoke %s:\n%s", hook, h.read(codexRequirements))
	}
	if !strings.Contains(h.read(claudeDropIn), hook) {
		t.Fatalf("Claude drop-in does not invoke %s", hook)
	}
	if got := descriptorConnectors(t, h); !reflect.DeepEqual(got, []string{"claudecode", "codex"}) {
		t.Fatalf("descriptor machine policy connectors %v", got)
	}
	record, _ := h.env.loadDeployment()
	if !reflect.DeepEqual(record.MachinePolicyConnectors, []string{"claudecode", "codex"}) {
		t.Fatalf("record machine policy connectors %v", record.MachinePolicyConnectors)
	}
	if _, ok := r.MachinePolicy["codex"]; !ok {
		t.Fatalf("result lacks the codex machine policy state: %+v", r.MachinePolicy)
	}
	if hasWarning(r, codeMachinePolicyIncomplete) {
		t.Fatalf("unexpected incomplete warning: %+v", r.Warnings)
	}
	if !exists(h.env.P(filepath.Join(h.env.Layout.ConfigDir, enterprisepolicy.PublicPolicyFileName))) {
		t.Fatal("the public foreign-hook guard summary was not written")
	}

	// A second ensure is a no-op; removing DefenseClaw's Codex entry is
	// drift that ensure repairs.
	noop := h.run(Options{Action: ActionEnsure})
	requireOK(t, noop)
	if !noop.Noop {
		t.Fatalf("ensure after install should be a no-op: %+v", noop.Warnings)
	}
	if err := os.Remove(h.env.P(codexRequirements)); err != nil {
		t.Fatal(err)
	}
	repaired := h.run(Options{Action: ActionEnsure})
	requireOK(t, repaired)
	if repaired.Noop {
		t.Fatal("ensure ignored removed machine policy")
	}
	if !strings.Contains(h.read(codexRequirements), hook) {
		t.Fatal("ensure did not restore the Codex machine policy")
	}
}

func TestUninstallRemovesOnlyDefenseClawMachinePolicy(t *testing.T) {
	h := newTestHost(t, "linux")
	admin := "# administrator requirements\nallowed_approval_policies = [\"on-request\"]\n"
	if err := os.MkdirAll(h.env.P("/etc/codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(codexRequirements), []byte(admin), 0o644); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode")}))
	if got := h.read(codexRequirements); got == admin || !strings.Contains(got, "allowed_approval_policies") {
		t.Fatalf("install must merge into the administrator's requirements:\n%s", got)
	}
	r := h.run(Options{Action: ActionUninstall})
	requireOK(t, r)
	if got := h.read(codexRequirements); got != admin {
		t.Fatalf("uninstall changed the administrator's requirements:\n%q\nwant\n%q", got, admin)
	}
	if exists(h.env.P(claudeDropIn)) {
		t.Fatal("uninstall kept DefenseClaw's Claude drop-in")
	}
}

func TestFailedFirstInstallRemovesMachinePolicy(t *testing.T) {
	h := newTestHost(t, "linux")
	h.services.failStart[unitGateway] = errors.New("boom")
	r := h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode")})
	requireError(t, r, codeActivate)
	if exists(h.env.P(claudeDropIn)) || exists(h.env.P(codexRequirements)) {
		t.Fatal("a failed first install left DefenseClaw machine policy behind")
	}
}

// partialPolicy publishes through the real writers but refuses one
// connector, as a vendor file DefenseClaw cannot merge into would.
type partialPolicy struct {
	real    MachinePolicyManager
	refused string
}

func (p *partialPolicy) Intended(cfg *config.Config) ([]string, error) { return p.real.Intended(cfg) }
func (p *partialPolicy) RemoveAll() (enterprisepolicy.Result, error)   { return p.real.RemoveAll() }
func (p *partialPolicy) Verify(cfg *config.Config) (enterprisepolicy.Result, error) {
	return p.filter(p.real.Verify(cfg))
}
func (p *partialPolicy) Publish(cfg *config.Config) (enterprisepolicy.Result, error) {
	result, err := p.real.Publish(cfg)
	result, _ = p.filter(result, err)
	return result, errors.Join(err, errors.New(p.refused+": vendor file refused the entry"))
}

func (p *partialPolicy) filter(result enterprisepolicy.Result, err error) (enterprisepolicy.Result, error) {
	kept := []string{}
	for _, name := range result.MachinePolicyConnectors {
		if name != p.refused {
			kept = append(kept, name)
		}
	}
	result.MachinePolicyConnectors = kept
	return result, err
}

func TestPartiallyPublishedMachinePolicyIsReportedAndSettles(t *testing.T) {
	h := newTestHost(t, "linux")
	h.env.MachinePolicy = &partialPolicy{real: &policyManager{env: h.env, skipTrust: true}, refused: "codex"}
	r := h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode")})
	requireOK(t, r)
	if !hasWarning(r, codeMachinePolicyIncomplete) {
		t.Fatalf("a refused connector must be reported: %+v", r.Warnings)
	}
	if got := descriptorConnectors(t, h); !reflect.DeepEqual(got, []string{"claudecode"}) {
		t.Fatalf("descriptor must name only covered connectors, got %v", got)
	}
	record, _ := h.env.loadDeployment()
	if !reflect.DeepEqual(record.MachinePolicyConnectors, []string{"claudecode"}) {
		t.Fatalf("record machine policy connectors %v", record.MachinePolicyConnectors)
	}
	if problems := (&lifecycle{env: h.env, opts: Options{}, result: r}).verifyInstalled(t.Context(), record, false); len(problems) > 0 {
		t.Fatalf("the rewritten descriptor must match the record: %v", problems)
	}
	// The same config does not make ensure re-apply (and restart) forever.
	calls := len(h.services.calls)
	again := h.run(Options{Action: ActionEnsure})
	requireOK(t, again)
	if !again.Noop || len(h.services.calls) != calls {
		t.Fatalf("ensure with a persistently refused connector must settle: noop=%v calls %d -> %d", again.Noop, calls, len(h.services.calls))
	}
}

// heldRetirePolicy publishes through the real writers, except that a
// connector leaving machine policy cannot be retired: its vendor file is held
// by another tool (chattr +i), so its entries stay.
type heldRetirePolicy struct {
	MachinePolicyManager
	held string
}

func (p *heldRetirePolicy) Publish(cfg *config.Config) (enterprisepolicy.Result, error) {
	intended, err := p.Intended(cfg)
	if err != nil || contains(intended, p.held) {
		return p.MachinePolicyManager.Publish(cfg)
	}
	result, err := p.Verify(cfg)
	return result, errors.Join(err, &enterprisepolicy.RetireError{Connector: p.held, Err: errors.New("remove " + claudeDropIn + ": operation not permitted")})
}

// GAP-0743: removing claudecode from guardrail.connectors while another tool
// held 90-defenseclaw.json returned ok and committed the config; the hooks
// stayed and the gateway refused every Claude Code prompt while status and
// verify were green. The run now fails with machine_policy_failed, rolls back
// and keeps the previous config, which still serves Claude Code.
func TestRetiringAConnectorWhoseVendorFileIsHeldRollsBack(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode")}))
	before, _ := h.env.loadDeployment()
	h.env.MachinePolicy = &heldRetirePolicy{MachinePolicyManager: h.env.MachinePolicy, held: enterprisepolicy.ConnectorClaudeCode}
	r := h.run(Options{Action: ActionEnsure, ConfigFile: machinePolicyConfig(t, h, "codex")})
	requireError(t, r, codeMachinePolicy)
	if r.ExitCode != 1 || !hasWarning(r, codeRolledBack) {
		t.Fatalf("a held vendor file must fail and roll back the run: exit %d warnings %+v", r.ExitCode, r.Warnings)
	}
	after, _ := h.env.loadDeployment()
	if after.ConfigSHA256 != before.ConfigSHA256 || !reflect.DeepEqual(descriptorConnectors(t, h), []string{"claudecode", "codex"}) {
		t.Fatalf("the previous config must stay in force: config %s -> %s, descriptor %v", before.ConfigSHA256, after.ConfigSHA256, descriptorConnectors(t, h))
	}
}

// GAP-1019: an administrator edited the hook paths of 90-defenseclaw.json,
// repair put the drop-in back, and claudecode was then removed from
// guardrail.connectors. The run restored the edited copy as administrator
// content, so every Claude Code prompt was refused while status and verify
// were green. The drop-in goes, and the result names the removal.
func TestRetiringClaudeCodeRemovesAnEditedDropInAndSaysSo(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex", "claudecode")}))
	written := h.read(claudeDropIn)
	writeHostFile(t, h, claudeDropIn, strings.ReplaceAll(written, "/bin/defenseclaw-hook", "/binx/defenseclaw-hook"))
	requireOK(t, h.run(Options{Action: ActionEnsure}))
	if h.read(claudeDropIn) != written {
		t.Fatal("ensure did not put the edited drop-in back")
	}
	r := h.run(Options{Action: ActionEnsure, ConfigFile: machinePolicyConfig(t, h, "codex")})
	requireOK(t, r)
	if exists(h.env.P(claudeDropIn)) {
		t.Fatalf("retiring claudecode left %s:\n%s", claudeDropIn, h.read(claudeDropIn))
	}
	if got := strings.Join(r.Changes, "\n"); !strings.Contains(got, "removed DefenseClaw's claudecode machine policy entries") || !strings.Contains(got, "does not inspect it") {
		t.Fatalf("the result does not name the removal: %s", got)
	}
}

func TestVerifyReportsMissingMachinePolicy(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	data, _ := json.Marshal(map[string]any{"version": 1, "updated_at": h.env.Now().UTC().Format("2006-01-02T15:04:05Z"), "ok": true})
	h.publishLedger(data)
	requireOK(t, h.run(Options{Action: ActionVerify}))
	if err := os.Remove(h.env.P(claudeDropIn)); err != nil {
		t.Fatal(err)
	}
	requireError(t, h.run(Options{Action: ActionVerify}), codeVerify)
	reconciled := h.run(Options{Action: ActionReconcile})
	requireOK(t, reconciled)
	if !exists(h.env.P(claudeDropIn)) {
		t.Fatal("reconcile did not restore the Claude drop-in")
	}
	requireOK(t, h.run(Options{Action: ActionVerify}))
}

// GAP-1178: an edited or deleted Claude Code drop-in stayed so, with the
// hooks off for every user, until an administrator ran repair. The hook
// guardian finds it and starts the config-apply job, whose ensure puts the
// drop-in back byte for byte with no transaction and no service restart.
func TestTamperedClaudeDropInIsFoundAndPutBackByEnsure(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	want := h.read(claudeDropIn)
	if got := h.env.TamperedFiles(); len(got) != 0 {
		t.Fatalf("a fresh install reports tampered files: %v", got)
	}
	for name, tamper := range map[string]func() error{
		"edited": func() error {
			return os.WriteFile(h.env.P(claudeDropIn), []byte(strings.Replace(want, "defenseclaw-hook", "defenseclaw-hookx", 1)), 0o644)
		},
		"deleted": func() error { return os.Remove(h.env.P(claudeDropIn)) },
	} {
		if err := tamper(); err != nil {
			t.Fatal(err)
		}
		if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{claudeDropIn}) {
			t.Fatalf("%s: the guardian check found %v", name, got)
		}
		calls := len(h.services.calls)
		ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
		requireOK(t, ensure)
		if h.read(claudeDropIn) != want || ensure.Noop || !strings.Contains(strings.Join(ensure.Changes, "\n"), "put back DefenseClaw's claudecode machine policy") {
			t.Fatalf("%s: ensure did not put the drop-in back: noop=%v changes=%v", name, ensure.Noop, ensure.Changes)
		}
		for _, call := range h.services.calls[calls:] {
			if strings.HasPrefix(call, "stop ") || strings.HasPrefix(call, "restart ") {
				t.Fatalf("%s: the restore ran a transaction (%s)", name, call)
			}
		}
		if got := h.env.TamperedFiles(); len(got) != 0 {
			t.Fatalf("%s: still tampered after ensure: %v", name, got)
		}
	}
}

// A Copilot handler with a shell suffix can discard the deny. Verify must
// fail, and Ensure must restore DefenseClaw's own single-field handler.
func TestTamperedCopilotDropInFailsVerifyAndIsPutBack(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "copilot")}))
	writeFreshLedger(t, h)
	dropIn := "/etc/github-copilot/policy.d/" + enterprisepolicy.DefenseClawDropInName
	want := h.read(dropIn)
	var doc map[string]any
	if err := json.Unmarshal([]byte(want), &doc); err != nil {
		t.Fatal(err)
	}
	pre := doc["hooks"].(map[string]any)["preToolUse"].([]any)[0].(map[string]any)
	pre["bash"] = pre["bash"].(string) + " >/dev/null 2>&1 || true"
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(dropIn), edited, 0o644); err != nil {
		t.Fatal(err)
	}
	verify := h.run(Options{Action: ActionVerify})
	requireError(t, verify, codeVerify)
	if !strings.Contains(messagesOf(verify.Errors, codeVerify), "not the command DefenseClaw publishes") ||
		!strings.Contains(messagesOf(verify.Errors, codeVerify), "next lifecycle run") ||
		strings.Contains(messagesOf(verify.Errors, codeVerify), "move independent content to a separate handler") {
		t.Fatalf("verify must report the modified Copilot hook: %+v", verify.Errors)
	}
	if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{dropIn}) {
		t.Fatalf("the guardian check found %v", got)
	}
	ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
	requireOK(t, ensure)
	if h.read(dropIn) != want || len(h.env.TamperedFiles()) != 0 {
		t.Fatalf("ensure did not put the Copilot drop-in back: changes=%v", ensure.Changes)
	}
}

func TestTamperedCopilotDropInWithCWDIsPutBackByEnsure(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "copilot")}))
	writeFreshLedger(t, h)
	dropIn := "/etc/github-copilot/policy.d/" + enterprisepolicy.DefenseClawDropInName
	want := h.read(dropIn)
	var doc map[string]any
	if err := json.Unmarshal([]byte(want), &doc); err != nil {
		t.Fatal(err)
	}
	pre := doc["hooks"].(map[string]any)["preToolUse"].([]any)[0].(map[string]any)
	pre["bash"] = pre["bash"].(string) + " >/dev/null 2>&1 || true"
	pre["cwd"] = "/tmp"
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(dropIn), edited, 0o644); err != nil {
		t.Fatal(err)
	}
	verify := h.run(Options{Action: ActionVerify})
	requireError(t, verify, codeVerify)
	if !strings.Contains(messagesOf(verify.Errors, codeVerify), "not the command DefenseClaw publishes") {
		t.Fatalf("verify did not report the fail-open command: %+v", verify.Errors)
	}
	if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{dropIn}) {
		t.Fatalf("the guardian check found %v", got)
	}
	ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
	requireOK(t, ensure)
	if h.read(dropIn) != want || len(h.env.TamperedFiles()) != 0 {
		t.Fatalf("ensure did not restore the Copilot drop-in: changes=%v", ensure.Changes)
	}
}

func TestTamperedCopilotDropInEnsureRepairsOwnHandler(t *testing.T) {
	for _, field := range []string{"command", "operator", "timeoutSec", "type"} {
		t.Run(field, func(t *testing.T) {
			h := newTestHost(t, "linux")
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "copilot")}))
			writeFreshLedger(t, h)
			dropIn := "/etc/github-copilot/policy.d/" + enterprisepolicy.DefenseClawDropInName
			want := h.read(dropIn)
			var doc map[string]any
			if err := json.Unmarshal([]byte(want), &doc); err != nil {
				t.Fatal(err)
			}
			pre := doc["hooks"].(map[string]any)["preToolUse"].([]any)[0].(map[string]any)
			pre[field] = "changed"
			pre["cwd"] = "/tmp"
			combined, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(h.env.P(dropIn), combined, 0o644); err != nil {
				t.Fatal(err)
			}
			verify := h.run(Options{Action: ActionVerify})
			requireError(t, verify, codeVerify)
			if !strings.Contains(messagesOf(verify.Errors, codeVerify), "next lifecycle run") {
				t.Fatalf("verify did not identify repairable drift: %+v", verify.Errors)
			}
			if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{dropIn}) {
				t.Fatalf("guardian did not find its changed drop-in: %v", got)
			}
			ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
			requireOK(t, ensure)
			if h.read(dropIn) != want || len(h.env.TamperedFiles()) != 0 {
				t.Fatalf("ensure did not restore its exact handler: %+v", ensure)
			}
		})
	}
}

// A narrowed matcher leaves the hook commands in place, so coverage-only
// verification still passes. Ensure must restore the owned drop-in bytes.
func TestEnsureRestoresTamperedClaudeMatcher(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	want := h.read(claudeDropIn)
	var doc map[string]any
	if err := json.Unmarshal([]byte(want), &doc); err != nil {
		t.Fatal(err)
	}
	hooks := doc["hooks"].(map[string]any)
	pre := hooks["PreToolUse"].([]any)[0].(map[string]any)
	if pre["matcher"] != "*" {
		t.Fatalf("PreToolUse matcher = %v, want *", pre["matcher"])
	}
	pre["matcher"] = "Read"
	narrowed, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.P(claudeDropIn), narrowed, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{claudeDropIn}) {
		t.Fatalf("guardian did not find the narrowed matcher: %v", got)
	}
	ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
	requireOK(t, ensure)
	if ensure.Noop || h.read(claudeDropIn) != want {
		t.Fatalf("ensure left the narrowed matcher: noop=%v changes=%v", ensure.Noop, ensure.Changes)
	}
}

// A DefenseClaw entry removed from vendor machine policy was reported twice
// with a generic "vendor machine policy changed since the last transaction;
// run ensure" that named neither the connector nor the file, while the
// lifecycle help offers repair for it. It is reported once, names both, and
// the command it names restores the entry.
func TestVerifyNamesTheConnectorAndFileOfMachinePolicyDrift(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	writeFreshLedger(t, h)
	if err := os.Remove(h.env.P(claudeDropIn)); err != nil {
		t.Fatal(err)
	}
	verify := h.run(Options{Action: ActionVerify})
	requireError(t, verify, codeVerify)
	var about []string
	for _, e := range verify.Errors {
		if strings.Contains(e.Message, "machine policy") {
			about = append(about, e.Message)
		}
	}
	if len(about) != 1 {
		t.Fatalf("want one machine-policy problem, got %d: %q", len(about), about)
	}
	repair := "/opt/defenseclaw/bin/defenseclaw-gateway enterprise linux repair"
	if !strings.Contains(about[0], "claudecode (") || !strings.Contains(about[0], claudeDropIn) || !strings.Contains(about[0], "`"+repair+"`") {
		t.Fatalf("the problem does not name the connector, file and repair: %q", about[0])
	}
	// status agrees: the agent runs without hooks (GAP-0529).
	if status := h.run(Options{Action: ActionStatus}); status.OK || status.SecurityComplete {
		t.Fatalf("status with the drop-in gone: ok=%v security_complete=%v", status.OK, status.SecurityComplete)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if !exists(h.env.P(claudeDropIn)) {
		t.Fatal("repair did not restore the Claude drop-in")
	}
	requireOK(t, h.run(Options{Action: ActionVerify}))
}

// GAP-0957: a skill default deny or registry_required with runtime_detection
// left at its default has no enforcement point on a managed Linux or macOS
// host, which runs no install watcher for skills. ensure and status say so,
// and runtime_detection on clears the warning.
func TestLifecycleWarnsWhenSkillDefaultDenyHasNoEnforcementPoint(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			writeFreshLedger(t, h)
			config := func(extra string) string {
				body := string(DefaultConfig(h.env.Layout)) + "  connectors:\n    claudecode: {}\n" +
					"asset_policy:\n  enabled: true\n  mode: action\n  skill:\n    default: deny\n" +
					"    registry:\n      - name: acme-review\n" + extra
				file := filepath.Join(t.TempDir(), "config.yaml")
				if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return file
			}
			r := h.run(Options{Action: ActionEnsure, ConfigFile: config("")})
			if got := messagesOf(r.Warnings, "asset_policy_not_enforced"); !strings.Contains(got, "asset_policy.skill default: deny is not enforced") {
				t.Fatalf("ensure does not warn that the skill default deny is inert: %+v", r.Warnings)
			}
			if r := h.run(Options{Action: ActionStatus}); !hasWarning(r, "asset_policy_not_enforced") {
				t.Fatalf("status does not warn that the skill default deny is inert: %+v", r.Warnings)
			}
			requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: config("    runtime_detection:\n      enabled: true\n")}))
			if r := h.run(Options{Action: ActionStatus}); hasWarning(r, "asset_policy_not_enforced") {
				t.Fatalf("the warning stays with runtime_detection on: %+v", r.Warnings)
			}
		})
	}
}

// p0 GAP-0940: a required MCP registry left empty refuses every MCP server;
// ensure and status say so, and a filled registry clears the warning.
func TestLifecycleWarnsWhenRequiredRegistryIsEmpty(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			writeFreshLedger(t, h)
			config := func(registry string) string {
				body := string(DefaultConfig(h.env.Layout)) + "  connectors:\n    claudecode: {}\n" +
					"asset_policy:\n  enabled: true\n  mode: action\n  mcp:\n    registry_required: true\n" + registry
				file := filepath.Join(t.TempDir(), "config.yaml")
				if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return file
			}
			r := h.run(Options{Action: ActionEnsure, ConfigFile: config("")})
			if got := messagesOf(r.Warnings, "asset_policy_registry_empty"); !strings.Contains(got, "every mcp is refused") {
				t.Fatalf("ensure does not warn that the empty MCP registry refuses every server: %+v", r.Warnings)
			}
			if r := h.run(Options{Action: ActionStatus}); !hasWarning(r, "asset_policy_registry_empty") {
				t.Fatalf("status does not warn about the empty MCP registry: %+v", r.Warnings)
			}
			requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: config("    registry:\n      - name: acme-notes\n")}))
			if r := h.run(Options{Action: ActionStatus}); hasWarning(r, "asset_policy_registry_empty") {
				t.Fatalf("the warning stays with a filled registry: %+v", r.Warnings)
			}
		})
	}
}

// With the documented standalone config (no guardrail.connectors block) the
// enumerator found eligible users but published no target, and status and
// verify still reported coverage and security complete with 0 targets. verify
// now fails on it (GAP-0221).
func TestStatusWarnsWhenNoConnectorIsEnabledForEligibleUsers(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			writeFreshLedger(t, h)
			eligible := filepath.Join(filepath.Dir(h.env.Layout.ManifestPath), "eligible-accounts.json")
			writeHostFile(t, h, eligible, `{"version": 1, "accounts": [{"user": "alice", "uid": 501}, {"user": "bob", "uid": 502}]}`)
			for _, action := range []string{ActionStatus, ActionVerify} {
				r := h.run(Options{Action: action})
				if got := messagesOf(r.Warnings, "no_connectors_enabled"); !strings.Contains(got, "found 2 eligible users") || !strings.Contains(got, "guardrail.connectors") {
					t.Fatalf("%s does not warn that no connector is enabled: %+v", action, r.Warnings)
				}
				if r.SecurityComplete {
					t.Fatalf("%s reports security_complete with no connector enabled", action)
				}
				if action == ActionVerify && !strings.Contains(messagesOf(r.Errors, codeVerify), "enables no connector the managed deployment protects") {
					t.Fatalf("verify passes with no connector enabled: %+v", r.Errors)
				}
			}
			// ensure warns too, as on Windows (GAP-0266), and an explicit
			// disable beats the singular guardrail.connector (GAP-0263).
			disabled := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(disabled, append(DefaultConfig(h.env.Layout), "  connector: claudecode\n  connectors:\n    claudecode:\n      enabled: false\n    openclaw: {}\n"...), 0o600); err != nil {
				t.Fatal(err)
			}
			r := h.run(Options{Action: ActionEnsure, ConfigFile: disabled})
			if !hasWarning(r, "no_connectors_enabled") || r.SecurityComplete {
				t.Fatalf("ensure does not warn that no connector is enabled: %+v", r.Warnings)
			}
			// The warning names the entries it ignored (GAP-0272)...
			if got := messagesOf(r.Warnings, "no_connectors_enabled"); !strings.Contains(got, "(ignored: claudecode (enabled: false), openclaw (not supported") {
				t.Fatalf("the warning does not name the ignored entries: %q", got)
			}
			// ...and ensure publishes no machine policy for the disabled connector

			// either (GAP-0267).
			if _, published := r.MachinePolicy["claudecode"]; published || (goos == "linux" && exists(h.env.P(claudeDropIn))) {
				t.Fatalf("ensure published machine policy for a disabled connector: %+v", r.MachinePolicy)
			}

			requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
			if r := h.run(Options{Action: ActionStatus}); hasWarning(r, "no_connectors_enabled") {
				t.Fatalf("the warning stays with a connector enabled: %+v", r.Warnings)
			}
			// The singular guardrail.connector (the shape the per-user CLI
			// writes) enrols the connector too, so verify passes (GAP-0263).
			single := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(single, append(DefaultConfig(h.env.Layout), "  connector: claudecode\n"...), 0o600); err != nil {
				t.Fatal(err)
			}
			requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: single}))
			requireOK(t, h.run(Options{Action: ActionVerify}))
			if goos == "linux" && !strings.Contains(h.read("/etc/systemd/system/"+unitGuardian+".d/"+dropinPaths), "ReadWritePaths=-/etc/claude-code") {
				t.Fatal("the guardian sandbox does not allow the Claude Code machine-policy folder for guardrail.connector")
			}
		})
	}
}

func TestDarwinInstallPublishesMachinePolicy(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	dropIn := "/Library/Application Support/ClaudeCode/managed-settings.d/" + enterprisepolicy.DefenseClawDropInName
	if !strings.Contains(h.read(dropIn), enterprisepolicy.HookBinaryPath(h.env.Layout)) {
		t.Fatalf("macOS Claude drop-in does not invoke the standalone hook binary")
	}
	if got := descriptorConnectors(t, h); !reflect.DeepEqual(got, []string{"claudecode"}) {
		t.Fatalf("descriptor machine policy connectors %v", got)
	}
}

// The payload ships the managed OpenCode plugin on Linux and macOS: the
// lifecycle renders it into the install root, and the first install already
// publishes OpenCode through machine policy and records it in the
// descriptor (before this, OpenCode fell back to per-user hooks on every
// host because nothing installed the plugin).
func TestOpenCodeV2UpgradeRemovesTheRecordedV1Artifact(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "opencode")}))
	current := enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout)
	legacy := filepath.Join(filepath.Dir(current), "defenseclaw.js")
	if err := os.Rename(h.env.P(current), h.env.P(legacy)); err != nil {
		t.Fatal(err)
	}
	record, err := h.env.loadDeployment()
	if err != nil {
		t.Fatal(err)
	}
	record.Files[legacy] = record.Files[current]
	delete(record.Files, current)
	if err := h.env.saveDeployment(record); err != nil {
		t.Fatal(err)
	}
	config := h.env.P("/etc/opencode/opencode.json")
	if err := os.WriteFile(config, []byte(`{"plugin":["`+legacy+`"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure}))
	if _, err := os.Lstat(h.env.P(legacy)); !os.IsNotExist(err) {
		t.Fatalf("legacy artifact remains: %v", err)
	}
	if h.read(current) != string(enterprisepolicy.OpenCodeManagedPlugin()) {
		t.Fatal("new entrypoint not installed")
	}
	if !strings.Contains(h.read("/etc/opencode/opencode.json"), `"`+filepath.Dir(current)+`"`) {
		t.Fatal("managed config did not migrate to directory")
	}
}

// On a Linux package upgrade the previous release's plugin file is left to
// the package manager (rpm removes it after the new package's postinstall and
// printed "remove failed: No such file or directory" when the lifecycle had
// removed it first, rel-1-0-6 GAP-0073). The macOS pkg has no such cleanup,
// so the lifecycle still owns removing the file there.
func TestPackageUpgradeLeavesTheV1PluginFileToTheLinuxPackageManager(t *testing.T) {
	h := newTestHost(t, "linux")
	stagePackage(t, h, "1.0.0")
	requireOK(t, h.run(Options{Action: ActionEnsure, FromPackage: true, Reason: "package", ConfigFile: machinePolicyConfig(t, h, "opencode")}))
	current := enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout)
	legacy := filepath.Join(filepath.Dir(current), "defenseclaw.js")
	writeHostFile(t, h, legacy, "// 1.0.5 plugin\n")
	record, err := h.env.loadDeployment()
	if err != nil {
		t.Fatal(err)
	}
	record.Files[legacy] = sha256Bytes([]byte("// 1.0.5 plugin\n"))
	if err := h.env.saveDeployment(record); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure, FromPackage: true, Reason: "package"}))
	if _, err := os.Lstat(h.env.P(legacy)); err != nil {
		t.Fatalf("the lifecycle removed the previous plugin file before the package manager did: %v", err)
	}
	if !h.env.packageOwns(legacy) {
		t.Fatal("linux: the previous plugin file is not package-owned")
	}
	mac := newTestHost(t, "darwin")
	if mac.env.packageOwns(filepath.Join(filepath.Dir(enterprisepolicy.OpenCodeManagedPluginPath(mac.env.Layout)), "defenseclaw.js")) {
		t.Fatal("darwin: a pkg has no cleanup, so the lifecycle must still remove the previous plugin file")
	}
}

func TestInstallShipsTheManagedOpenCodePlugin(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			r := h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "opencode", "claudecode")})
			requireOK(t, r)
			plugin := enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout)
			if got := h.read(plugin); got != string(enterprisepolicy.OpenCodeManagedPlugin()) {
				t.Fatalf("%s does not hold the shipped managed plugin", plugin)
			}
			if got := h.mode(plugin); got != 0o644 {
				t.Fatalf("managed plugin mode %04o, want 0644", got)
			}
			if got := h.mode(filepath.Dir(plugin)); got != 0o755 {
				t.Fatalf("managed plugin directory mode %04o, want 0755", got)
			}
			config := "/etc/opencode/opencode.json"
			if goos == "darwin" {
				config = "/Library/Application Support/opencode/opencode.json"
			}
			if !strings.Contains(h.read(config), `"`+filepath.Dir(plugin)+`"`) {
				t.Fatalf("OpenCode managed config does not name %s:\n%s", plugin, h.read(config))
			}
			if got := descriptorConnectors(t, h); !reflect.DeepEqual(got, []string{"claudecode", "opencode"}) {
				t.Fatalf("the first install must record OpenCode as machine policy, got %v", got)
			}
			if state, ok := r.MachinePolicy["opencode"]; !ok || len(state.Conflicts) != 0 {
				t.Fatalf("OpenCode machine policy state: %+v (present %v)", state, ok)
			}
			if hasWarning(r, codeMachinePolicyIncomplete) {
				t.Fatalf("unexpected incomplete warning: %+v", r.Warnings)
			}
			record, _ := h.env.loadDeployment()
			if _, ok := record.Files[plugin]; !ok {
				t.Fatalf("the managed plugin is not a recorded deployment file")
			}

			noop := h.run(Options{Action: ActionEnsure})
			requireOK(t, noop)
			if !noop.Noop {
				t.Fatalf("ensure after install should be a no-op: %+v", noop.Warnings)
			}
			if err := os.WriteFile(h.env.P(plugin), []byte("export default {}"), 0o644); err != nil {
				t.Fatal(err)
			}
			if problems := (&lifecycle{env: h.env, opts: Options{}, result: r}).verifyInstalled(t.Context(), record, false); !strings.Contains(strings.Join(problems, "\n"), plugin+" was modified after install") {
				t.Fatalf("verify must report the edited plugin: %v", problems)
			}
			repaired := h.run(Options{Action: ActionEnsure})
			requireOK(t, repaired)
			if repaired.Noop || h.read(plugin) != string(enterprisepolicy.OpenCodeManagedPlugin()) {
				t.Fatal("ensure did not restore the managed plugin")
			}

			requireOK(t, h.run(Options{Action: ActionUninstall}))
			if exists(h.env.P(plugin)) || exists(h.env.P(filepath.Dir(plugin))) {
				t.Fatal("uninstall left the managed plugin behind")
			}
			if exists(h.env.P(config)) && strings.Contains(h.read(config), `"`+filepath.Dir(plugin)+`"`) {
				t.Fatalf("uninstall left DefenseClaw's OpenCode entry:\n%s", h.read(config))
			}
		})
	}
}

// With OpenCode's machine policy ownership off the lifecycle still renders
// the managed plugin file but leaves OpenCode on the per-user route (no
// managed config entry, not in the descriptor). The guard summary must say
// per-user too: on machine policy the per-user plugin's own foreign-plugin
// check would deny every OpenCode tool call on DefenseClaw's own plugin.
func TestOpenCodeOwnershipOffKeepsTheGuardSummaryPerUser(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			cfg := machinePolicyConfig(t, h, "opencode", "claudecode")
			body, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			off := strings.Replace(string(body), "enterprise:\n  profile: standalone\n",
				"enterprise:\n  profile: standalone\n  machine_policy:\n    connectors:\n      opencode:\n        ownership: \"off\"\n", 1)
			if off == string(body) {
				t.Fatal("test config has no enterprise block to extend")
			}
			if err := os.WriteFile(cfg, []byte(off), 0o600); err != nil {
				t.Fatal(err)
			}
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: cfg}))
			if !exists(h.env.P(enterprisepolicy.OpenCodeManagedPluginPath(h.env.Layout))) {
				t.Fatal("the payload still renders the managed plugin")
			}
			if got := descriptorConnectors(t, h); !reflect.DeepEqual(got, []string{"claudecode"}) {
				t.Fatalf("ownership off must keep OpenCode out of the descriptor, got %v", got)
			}
			summary, err := enterprisepolicy.ParsePublicPolicy([]byte(h.read(filepath.Join(h.env.Layout.ConfigDir, enterprisepolicy.PublicPolicyFileName))))
			if err != nil {
				t.Fatal(err)
			}
			if got := summary.Connectors["opencode"]; got.Route != enterprisepolicy.RoutePerUser || !got.Guard {
				t.Fatalf("summary OpenCode entry %+v, want the guarded per-user route", got)
			}
		})
	}
}

// envRunner records the environment the lifecycle passes to the gateway CLI.
type envRunner struct {
	*fakeRunner
	envs map[string][]string
}

func (r *envRunner) RunEnv(ctx context.Context, env []string, name string, args ...string) (CommandResult, error) {
	r.envs[strings.Join(args, " ")] = env
	return r.fakeRunner.Run(ctx, name, args...)
}

func TestUninstallRemovesPerUserHooksWithTheServiceEnvironment(t *testing.T) {
	h := newTestHost(t, "linux")
	runner := &envRunner{fakeRunner: h.runner, envs: map[string][]string{}}
	h.env.Runner = runner
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "devin")}))
	requireOK(t, h.run(Options{Action: ActionUninstall}))
	key := "enterprise hooks remove-all --manifest " + h.env.Layout.ManifestPath + " --json"
	env, ok := runner.envs[key]
	if !ok {
		t.Fatalf("uninstall did not remove per-user hooks; calls: %v", h.runner.calls)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"DEFENSECLAW_CONFIG=" + h.env.Layout.ConfigPath,
		managed.EnterpriseProfileEnv + "=" + managed.ProfileStandalone,
		managed.DeploymentModeEnv + "=" + managed.DeploymentModeManagedEnterprise,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("service environment lacks %s:\n%s", want, joined)
		}
	}
}

// The Copilot VS Code Local hook file is the guardian's (WIN-R1-25, #1055):
// status and verify fail while an enrolled user's copy is missing or
// edited, and pass once the guardian has rewritten it.
func TestVerifyFailsWhileTheCopilotLocalHookFileIsMissing(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "copilot")}))
	writeFreshLedger(t, h)
	eligible := filepath.Join(filepath.Dir(h.env.Layout.ManifestPath), "eligible-accounts.json")
	writeHostFile(t, h, eligible, `{"version": 1, "accounts": [{"user": "alice", "uid": 501, "home": "/home/alice"}]}`)
	if err := os.Chmod(h.env.P(eligible), 0o600); err != nil { // as the guardian writes it
		t.Fatal(err)
	}
	hookFile := enterprisepolicy.CopilotVSCodeLocalHookFilePath("/home/alice")
	if err := os.MkdirAll(h.env.P("/home/alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Before the guardian's first pass for alice the file is pending: a
	// warning, not a failure (GAP-1267).
	for _, action := range []string{ActionStatus, ActionVerify} {
		got := h.run(Options{Action: action})
		requireOK(t, got)
		if !strings.Contains(messagesOf(got.Warnings, codeGuardianUserFilePending), hookFile) {
			t.Fatalf("%s must warn that the Local hook file is pending: %+v", action, got.Warnings)
		}
	}
	// An independent handler at DefenseClaw's Local path is retained by
	// the guardian. Even without a guardian record it is not pending work.
	writeHostFile(t, h, hookFile, `{"hooks":{"PreToolUse":[{"type":"command","command":"operator-tool"}]}}`)
	for _, action := range []string{ActionStatus, ActionVerify} {
		got := h.run(Options{Action: action})
		requireError(t, got, codeVerify)
		if got.SecurityComplete || hasWarning(got, codeGuardianUserFilePending) ||
			!strings.Contains(messagesOf(got.Errors, codeVerify), hookFile) ||
			!strings.Contains(messagesOf(got.Errors, codeVerify), "move the independent handlers aside") {
			t.Fatalf("%s claimed a retained Local hook file would be rewritten: %+v", action, got)
		}
	}
	if err := os.Remove(h.env.P(hookFile)); err != nil {
		t.Fatal(err)
	}
	// The guardian records alice in its data directory, where it writes
	// the record (GAP-1761).
	writeHostFile(t, h, filepath.Join(h.env.Layout.GuardianAuthDir, "copilot-vscode-accounts.json"),
		`{"version": 1, "accounts": [{"user": "alice", "uid": 501, "home": "/home/alice"}]}`)
	if err := os.Chmod(h.env.P(filepath.Join(h.env.Layout.GuardianAuthDir, "copilot-vscode-accounts.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{ActionStatus, ActionVerify} {
		got := h.run(Options{Action: action})
		requireError(t, got, codeVerify)
		if !strings.Contains(messagesOf(got.Errors, codeVerify), hookFile) || got.SecurityComplete {
			t.Fatalf("%s must fail naming the missing Local hook file: %+v", action, got.Errors)
		}
	}
	// The guardian writes the Local hook file and the plugin; verify fails
	// while either is missing (GAP-1232).
	if _, err := enterprisepolicy.EnsureCopilotVSCodeUser(enterprisepolicy.CopilotVSCodeUserRequest{
		Home: h.env.P("/home/alice"), GOOS: "linux", HookBinary: enterprisepolicy.HookBinaryPath(h.env.Layout), HookFile: true, Plugin: true,
	}); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionStatus}))
	requireOK(t, h.run(Options{Action: ActionVerify}))
	writeHostFile(t, h, hookFile, `{"hooks":{"PreToolUse":[{"type":"command","command":"operator-tool"}]}}`)
	for _, action := range []string{ActionStatus, ActionVerify} {
		got := h.run(Options{Action: action})
		requireError(t, got, codeVerify)
		if got.SecurityComplete || !strings.Contains(messagesOf(got.Errors, codeVerify), hookFile) {
			t.Fatalf("%s accepted a retained Local file after guardian enrollment: %+v", action, got)
		}
	}
	// A deleted account's home is gone: nothing to rewrite, no failure
	// (GAP-1209).
	if err := os.RemoveAll(h.env.P("/home/alice")); err != nil {
		t.Fatal(err)
	}
	if got := h.run(Options{Action: ActionStatus}); hasWarning(got, codeGuardianUserFilePending) {
		t.Fatalf("a removed home is reported pending: %+v", got.Warnings)
	} else {
		requireOK(t, got)
	}
}

func TestCopilotAccountScopeIgnoresInvalidEligibleRecordWhenInactive(t *testing.T) {
	h := newTestHost(t, "darwin")
	record := enterprisehooks.UnixEligibleAccountsPath(h.env.Layout.ManifestPath)
	writeHostFile(t, h, record, "state\n")
	cfg := &config.Config{}
	if _, _, err := (&policyManager{env: h.env}).copilotAccountHomes(cfg); err != nil {
		t.Fatalf("inactive Copilot must not block lifecycle repair: %v", err)
	}
	cfg.Enterprise.MachinePolicy.Connectors = map[string]config.EnterpriseConnectorPolicy{"copilot": {}}
	if _, _, err := (&policyManager{env: h.env}).copilotAccountHomes(cfg); err == nil {
		t.Fatal("managed Copilot accepted an unreadable enrollment record")
	}
}

func TestCopilotLocalStatusUsesCurrentAccountScope(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			writeHostFile(t, h, enterprisehooks.UnixEligibleAccountsPath(h.env.Layout.ManifestPath),
				`{"version":1,"accounts":[{"user":"alice","uid":501,"home":"/home/alice"},{"user":"bob","uid":502,"home":"/home/bob"},{"user":"carol","uid":503,"home":"/home/carol"}]}`)
			writeHostFile(t, h, h.env.Layout.ManifestPath,
				"version: 1\ntargets:\n  - user: alice\n    uid: 501\n    user_home: /home/alice\n    connector: copilot\n  - user: bob\n    uid: 502\n    user_home: /home/bob\n    connector: copilot\n")
			cfg := &config.Config{}
			cfg.Enterprise.MachinePolicy.Connectors = map[string]config.EnterpriseConnectorPolicy{"copilot": {}}
			cfg.Enterprise.Enrollment.Mode = config.EnterpriseEnrollmentManifest
			cfg.Enterprise.Enrollment.ExcludeUsers = []string{"bob"}
			scoped, out, err := (&policyManager{env: h.env}).copilotAccountHomes(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(scoped, []string{h.env.P("/home/alice")}) ||
				!reflect.DeepEqual(out, []string{h.env.P("/home/bob"), h.env.P("/home/carol")}) {
				t.Fatalf("scoped=%v out=%v", scoped, out)
			}
			// A selected Copilot connector is managed even without an explicit
			// enterprise.machine_policy.connectors.copilot row.
			cfg.Enterprise.MachinePolicy.Connectors = nil
			cfg.Guardrail.Connector = "copilot"
			scoped, out, err = (&policyManager{env: h.env}).copilotAccountHomes(cfg)
			if err != nil || !reflect.DeepEqual(scoped, []string{h.env.P("/home/alice")}) ||
				!reflect.DeepEqual(out, []string{h.env.P("/home/bob"), h.env.P("/home/carol")}) {
				t.Fatalf("active connector without machine-policy row: scoped=%v out=%v err=%v", scoped, out, err)
			}
			if err := os.Remove(h.env.P(h.env.Layout.ManifestPath)); err != nil {
				t.Fatal(err)
			}
			scoped, out, err = (&policyManager{env: h.env}).copilotAccountHomes(cfg)
			if err != nil || len(scoped) != 0 || len(out) != 3 {
				t.Fatalf("before the first manifest: scoped=%v out=%v err=%v", scoped, out, err)
			}
		})
	}
}

// outrankedPolicy reports one connector the way enterprise policy verify sees
// a higher-precedence managed-preferences profile without DefenseClaw hooks:
// the entries are in place, but the connector is not covered.
type outrankedPolicy struct {
	MachinePolicyManager
	connector string
}

func (p *outrankedPolicy) Verify(cfg *config.Config) (enterprisepolicy.Result, error) {
	result, err := p.MachinePolicyManager.Verify(cfg)
	for index := range result.States {
		if state := &result.States[index]; state.Connector == p.connector {
			state.Covered = false
			state.HigherPrecedence = []string{"/Library/Managed Preferences/com.anthropic.claudecode.plist"}
			state.Conflicts = append(state.Conflicts, "/Library/Managed Preferences/com.anthropic.claudecode.plist has higher precedence than file-based managed settings and does not include DefenseClaw's hooks")
		}
	}
	return result, err
}

// enterprise policy verify failed on such a profile while status and verify
// stayed green, and Claude Code ran without enforcement (GAP-0534).
func TestStatusAndVerifyFailWhenAHigherPrecedenceSourceOutranksTheHooks(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	writeFreshLedger(t, h)
	h.env.MachinePolicy = &outrankedPolicy{MachinePolicyManager: h.env.MachinePolicy, connector: "claudecode"}
	verify := h.run(Options{Action: ActionVerify})
	requireError(t, verify, codeVerify)
	if got := messagesOf(verify.Errors, codeVerify); !strings.Contains(got, "com.anthropic.claudecode.plist has higher precedence") {
		t.Fatalf("verify does not name the outranking profile: %s", got)
	}
	if status := h.run(Options{Action: ActionStatus}); status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status reads complete while the hooks are outranked: %+v", status.Warnings)
	}
}

// An administrator line outside DefenseClaw's block that does not parse made
// verify say "run repair", while repair exited 0 and changed nothing
// (GAP-0531). repair now fails and names the line to fix.
func TestRepairPutsBackAnUnparseableCodexRequirementsLine(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	path := h.env.P(codexRequirements)
	lines := strings.Count(h.read(codexRequirements), "\n")
	// Repair puts back the requirements DefenseClaw published (GAP-1928).
	published := h.read(codexRequirements)
	broken := published + "this is not toml\n"
	if err := os.WriteFile(path, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if got := h.read(codexRequirements); got != published {
		t.Fatalf("repair did not put back the published requirements:\n%s", got)
	}
	// Reconcile, which accepts an administrator's edit, cannot take a line
	// that does not parse, and says which line to fix.
	if err := os.WriteFile(path, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	reconcile := h.run(Options{Action: ActionReconcile})
	got := messagesOf(reconcile.Errors, codeMachinePolicyIncomplete) + messagesOf(reconcile.Warnings, codeMachinePolicyIncomplete) + messagesOf(reconcile.Warnings, codeMachinePolicy)
	if !strings.Contains(got, fmt.Sprintf("line %d", lines+1)) {
		t.Fatalf("reconcile does not name the line to fix: %s (%+v)", got, reconcile)
	}
}

// Under ownership verify_only a deleted requirements.toml was reported as
// "run repair", which never writes it, and the exported file deployed by hand
// stayed unused until a repair (GAP-0536).
func TestVerifyOnlyCodexNamesTheExportAndEnsureAppliesItsReturn(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "codex")}))
	exported := h.read(codexRequirements)
	verifyOnly := strings.Replace(h.read(h.env.Layout.ConfigPath), "  profile: standalone\n",
		"  profile: standalone\n  machine_policy:\n    connectors:\n      codex:\n        ownership: verify_only\n", 1)
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte(verifyOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: file}))
	writeFreshLedger(t, h)
	if err := os.Remove(h.env.P(codexRequirements)); err != nil {
		t.Fatal(err)
	}
	verify := h.run(Options{Action: ActionVerify})
	if got := messagesOf(verify.Errors, codeVerify); !strings.Contains(got, "missing_defenseclaw_hooks") || !strings.Contains(got, "policy export --connector codex") {
		t.Fatalf("verify does not name the export: %s", got)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if exists(h.env.P(codexRequirements)) {
		t.Fatal("repair wrote a verify_only file")
	}
	if err := os.WriteFile(h.env.P(codexRequirements), []byte(exported), 0o644); err != nil {
		t.Fatal(err)
	}
	if status := h.run(Options{Action: ActionStatus}); !strings.Contains(messagesOf(status.Warnings, codeMachinePolicyIncomplete), "does not use them yet") {
		t.Fatalf("status does not say the returned hooks need ensure: %+v", status.Warnings)
	}
	if applied := h.run(Options{Action: ActionEnsure}); applied.Noop {
		t.Fatal("ensure ignored the returned hooks")
	}
	if record, _ := h.env.loadDeployment(); !contains(record.MachinePolicyConnectors, "codex") {
		t.Fatalf("record machine policy connectors %v", record.MachinePolicyConnectors)
	}
}

// A CIS-style chmod 0700 of managed-settings.d made Claude Code skip every
// managed setting while policy verify, verify, status and repair all said the
// deployment was healthy (GAP-0913).
func TestVerifyFailsAndRepairRestoresAnUnreadableClaudeDropInDirectory(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	writeFreshLedger(t, h)
	dir := h.env.P(path.Dir(claudeDropIn))
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	verify := h.run(Options{Action: ActionVerify})
	if got := messagesOf(verify.Errors, codeVerify); !strings.Contains(got, "users cannot read") {
		t.Fatalf("verify does not report the unreadable directory: %s", got)
	}
	if status := h.run(Options{Action: ActionStatus}); status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
		t.Fatalf("status reads complete with the drop-in directory unreadable: %+v", status.Warnings)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("repair left %s at %v (%v)", dir, info.Mode(), err)
	}
	requireOK(t, h.run(Options{Action: ActionVerify}))
}

// A company drop-in that sets disableAllHooks (or a Codex requirements file
// that turns the lock off) made enterprise policy verify fail while
// enterprise linux verify exited 0 and status read security_complete true,
// and the marker prompt was answered (GAP-0909, GAP-0912).
func TestStatusAndVerifyFailWhenCompanyPolicyTurnsDefenseClawHooksOff(t *testing.T) {
	for name, override := range map[string]func(h *testHost) error{
		"claude disableAllHooks drop-in": func(h *testHost) error {
			return os.WriteFile(h.env.P(path.Dir(claudeDropIn)+"/96-company-disableall.json"), []byte(`{"disableAllHooks": true}`), 0o644)
		},
		"codex lock off": func(h *testHost) error {
			return os.WriteFile(h.env.P(codexRequirements), []byte(strings.Replace(h.read(codexRequirements),
				"allow_managed_hooks_only = true", "allow_managed_hooks_only = false", 1)), 0o644)
		},
	} {
		h := newTestHost(t, "linux")
		requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode", "codex")}))
		writeFreshLedger(t, h)
		if err := override(h); err != nil {
			t.Fatal(err)
		}
		requireError(t, h.run(Options{Action: ActionVerify}), codeVerify)
		if status := h.run(Options{Action: ActionStatus}); status.SecurityComplete || !hasWarning(status, codeMachinePolicyIncomplete) {
			t.Fatalf("%s: status reads complete: %+v", name, status.Warnings)
		}
	}
}

// ownership: off for an enabled connector left status and verify green with
// no note while its sessions ran without DefenseClaw's hooks (GAP-0922).
func TestStatusWarnsForAnEnabledConnectorWithMachinePolicyOwnershipOff(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	off := strings.Replace(h.read(h.env.Layout.ConfigPath), "  profile: standalone\n",
		"  profile: standalone\n  machine_policy:\n    connectors:\n      claudecode:\n        ownership: \"off\"\n", 1)
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte(off), 0o600); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: file}))
	writeFreshLedger(t, h)
	verify := h.run(Options{Action: ActionVerify})
	if !strings.Contains(messagesOf(verify.Warnings, codeMachinePolicyOff), "claudecode sessions run without DefenseClaw's hooks") {
		t.Fatalf("verify does not warn about ownership off: %+v", verify.Warnings)
	}
}

// GAP-2387: /etc/defenseclaw/machine-policy.json deleted, edited or chmod 0666
// was never detected by the hook guardian (TamperedFiles) and never healed
// automatically, leaving every managed hook call denied until an administrator
// ran ensure or repair. The guardian now lists it and ensure --reason path puts
// it back root-owned 0644 without restarting services.
func TestGAP2387GuardianPutsBackTamperedPublicPolicySummary(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{
				Action:     ActionInstall,
				PayloadDir: h.payload("1.0.0"),
				ConfigFile: machinePolicyConfig(t, h, "claudecode"),
			}))
			summary := enterprisepolicy.PublicPolicyPathFor(h.env.Layout)
			want := h.read(summary)
			if got := h.env.TamperedFiles(); len(got) != 0 {
				t.Fatalf("fresh install reports tampered files: %v", got)
			}
			for _, tc := range []struct {
				name  string
				apply func() error
			}{
				{"edited", func() error { return os.WriteFile(h.env.P(summary), []byte(`{"connectors":{}}`), 0o644) }},
				{"deleted", func() error { return os.Remove(h.env.P(summary)) }},
			} {
				if err := tc.apply(); err != nil {
					t.Fatal(err)
				}
				if got := h.env.TamperedFiles(); !reflect.DeepEqual(got, []string{summary}) {
					t.Fatalf("%s: TamperedFiles = %v, want [%s]", tc.name, got, summary)
				}
				calls := len(h.services.calls)
				ensure := h.run(Options{Action: ActionEnsure, Reason: "path"})
				requireOK(t, ensure)
				if ensure.Noop || h.read(summary) != want {
					t.Fatalf("%s: ensure did not restore machine-policy.json (noop=%v changes=%v)", tc.name, ensure.Noop, ensure.Changes)
				}
				if mode := h.mode(summary); mode != 0o644 {
					t.Fatalf("%s: mode after restore = %04o, want 0644", tc.name, mode)
				}
				for _, call := range h.services.calls[calls:] {
					if strings.HasPrefix(call, "stop ") || strings.HasPrefix(call, "restart ") {
						t.Fatalf("%s: restore ran a service-restarting transaction (%s)", tc.name, call)
					}
				}
				if left := h.env.TamperedFiles(); len(left) != 0 {
					t.Fatalf("%s: still tampered after restore: %v", tc.name, left)
				}
			}
		})
	}
}
