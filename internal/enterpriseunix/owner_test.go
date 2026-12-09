// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// ownerMatcher answers by account ID; err fails every lookup.
type ownerMatcher struct {
	mu       sync.Mutex
	profiles map[string][]string
	err      error
}

func (m *ownerMatcher) set(profiles map[string][]string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.profiles, m.err = profiles, err
}

func (m *ownerMatcher) Match(_ context.Context, a enterpriseowner.Account) (enterpriseowner.Match, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return enterpriseowner.Match{}, m.err
	}
	return enterpriseowner.Match{Profiles: m.profiles[a.ID]}, nil
}

const ownerOverlayPath = "policies/machine/eng-strict.yaml"

// ownerConfig is the managed default config with the control plane's
// current-mode keys: priority selection, a default profile, engineering
// (priority 1, overlay eng-strict) and contractors (priority 2).
func ownerConfig(t *testing.T, h *testHost) string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(DefaultConfig(h.env.Layout), &doc); err != nil {
		t.Fatal(err)
	}
	g := doc["guardrail"].(map[string]any)
	g["profile_selection"] = "priority"
	g["default_profile"] = "default"
	g["profiles"] = map[string]any{
		"default":     map[string]any{"mode": "observe"},
		"engineering": map[string]any{"mode": "action", "priority": 1, "machine_overlay": "eng-strict"},
		"contractors": map[string]any{"mode": "action", "priority": 2},
	}
	g["profile_assignments"] = []any{
		map[string]any{"profile": "engineering", "match": map[string]any{"groups": []any{"eng"}}},
		map[string]any{"profile": "contractors", "match": map[string]any{"groups": []any{"contractors"}}},
	}
	doc["enterprise"].(map[string]any)["owner_selection"] = map[string]any{
		"population": "enrolled", "overlays": map[string]any{"eng-strict": ownerOverlayPath},
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// newOwnerHost is a bundle host on 1.0.12 with alice (uid 1001) enrolled
// and a fake owner matcher.
func newOwnerHost(t *testing.T) (*bundleHost, *ownerMatcher) {
	t.Helper()
	b := newBundleHost(t)
	// The priority keys need DefenseClaw 1.0.12 installed and running.
	b.env.ProductVersion = config.ProfileSelectionMinProductVersion
	requireOK(t, b.run(Options{Action: ActionUpgrade, PayloadDir: b.payload(config.ProfileSelectionMinProductVersion)}))
	// The overlay changes a machine-level key without altering any profile.
	b.extra = map[string]string{ownerOverlayPath: "asset_policy:\n  enabled: true\n"}
	writeRooted(t, b.env.P(b.env.Layout.ManifestPath), "version: 1\ntargets:\n  - uid: 1001\n    user: alice\n    user_home: /home/alice\n    connector: codex\n")
	m := &ownerMatcher{profiles: map[string][]string{"1001": {"engineering"}}}
	b.env.OwnerMatcher = func(*config.Config) (enterpriseowner.Matcher, error) { return m, nil }
	return b, m
}

// ownerSigned is bundleHost.signed with the 1.0.12 product floor the
// priority keys need.
func (b *bundleHost) ownerDir(version uint64, cfg string) string {
	t := b.t
	t.Helper()
	root := t.TempDir()
	files := &enterprisebundle.Bundle{Files: map[string][]byte{enterprisebundle.ConfigName: []byte(cfg)}}
	writeRooted(t, filepath.Join(root, enterprisebundle.ConfigName), cfg)
	for name, content := range b.extra {
		writeRooted(t, filepath.Join(root, filepath.FromSlash(name)), content)
		files.Files[name] = []byte(content)
	}
	_, manifest, err := enterprisebundle.Compose(context.Background(), enterprisebundle.ComposeInput{
		Bundle: files, Root: root, BundleID: bundleID(version), TenantID: "acme", DeviceGroup: "eng",
		Platforms: []string{b.env.GOOS}, Version: version, CreatedAt: time.Now().Add(-time.Hour), CreatedBy: "operator:mdm-admin",
		ChangeSummary: fmt.Sprintf("version %d", version), ProductVersion: b.env.ProductVersion, HostPlatform: b.env.GOOS,
		MinProductVersion: config.ProfileSelectionMinProductVersion, Digester: b.env.BundleDigester,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := enterprisebundle.Sign(manifest, b.key, "k1")
	if err != nil {
		t.Fatal(err)
	}
	rawSig, _ := sig.Marshal()
	dir := t.TempDir()
	writeRooted(t, filepath.Join(dir, enterprisebundle.ManifestName), string(manifest))
	writeRooted(t, filepath.Join(dir, enterprisebundle.SignatureName), string(rawSig))
	for name, content := range files.Files {
		writeRooted(t, filepath.Join(dir, filepath.FromSlash(name)), string(content))
	}
	return dir
}

func (b *bundleHost) installedConfig() string {
	b.t.Helper()
	raw, err := os.ReadFile(b.env.P(b.env.Layout.ConfigPath))
	if err != nil {
		b.t.Fatal(err)
	}
	return string(raw)
}

func (b *bundleHost) ownerState() *enterprisebundle.OwnerState {
	b.t.Helper()
	st, err := b.env.bundleStore().LoadOwnerState()
	if err != nil {
		b.t.Fatal(err)
	}
	return st
}

// assetPolicyEnabled is a machine-level setting of an installed config.
func assetPolicyEnabled(t *testing.T, raw string) bool {
	t.Helper()
	var doc struct {
		AssetPolicy struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"asset_policy"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.AssetPolicy.Enabled
}

func (b *bundleHost) ownerChangeEvents() []enterprisestatus.ChangeEvent {
	b.t.Helper()
	dir := b.env.P(enterprisestatus.ChangeEventsDir(b.env.Layout.ConfigDir))
	entries, _ := os.ReadDir(dir)
	var out []enterprisestatus.ChangeEvent
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var ev enterprisestatus.ChangeEvent
		if json.Unmarshal(raw, &ev) == nil && ev.Kind == enterprisestatus.ChangeKindMachineOwner {
			out = append(out, ev)
		}
	}
	return out
}

// A bundle that selects a machine owner installs config.yaml with the
// owner's overlay through the bundle transaction; the gateway is held to
// the digest of that effective config, and the decision becomes current
// with the bundle.
func TestBundleApplyInstallsTheOwnerOverlay(t *testing.T) {
	b, _ := newOwnerHost(t)
	b.mapPromotedBundleOwners(1)
	path := b.ownerDir(1, ownerConfig(t, b.testHost))
	r := b.apply(path)
	requireOK(t, r)
	if !assetPolicyEnabled(t, b.installedConfig()) {
		t.Fatal("the owner overlay did not enable the machine asset policy")
	}
	rc := b.receipt(bundleID(1))
	if rc.State != enterprisebundle.StateConfirmed || rc.DigestComparable || !slices.Contains(rc.WarningCodes, enterprisebundle.WarnDigestOwnerOverlay) {
		t.Fatalf("receipt = %+v", rc)
	}
	owner := b.ownerState()
	if owner == nil || owner.Owner != "engineering" || owner.Overlay != "eng-strict" || owner.Provisional ||
		owner.BundleID != bundleID(1) || owner.Reason != enterprisebundle.OwnerReasonBundleApply || owner.Enrolled != 1 {
		t.Fatalf("owner state = %+v", owner)
	}
	if !strings.HasPrefix(owner.PopulationDigest, "sha256:") || strings.Contains(owner.PopulationDigest, "alice") {
		t.Fatalf("population digest %q", owner.PopulationDigest)
	}
	// The current bundle config every later run applies is the effective one.
	current, _, err := b.env.currentBundleConfig(b.env.bundleStore())
	if err != nil || string(current) != b.installedConfig() {
		t.Fatalf("current bundle config differs from the installed effective config: %v", err)
	}
	if events := b.ownerChangeEvents(); len(events) != 1 || events[0].OwnerProfile != "engineering" || events[0].Outcome != enterprisestatus.ChangeApplied {
		t.Fatalf("owner change events = %+v", events)
	}
	// A repeated delivery is already applied and keeps the owner.
	repeat := b.apply(path)
	requireOK(t, repeat)
	// (Not a noop here: the fake guardian has not reported on alice's row.)
	if !assetPolicyEnabled(t, b.installedConfig()) || b.ownerState().Owner != "engineering" {
		t.Fatalf("the repeat: noop %v (%s), asset policy %t, warnings %+v", repeat.Noop, repeat.NoopReason, assetPolicyEnabled(t, b.installedConfig()), repeat.Warnings)
	}
}

func TestOwnerReselectOnRepeatHonorsDeferRestart(t *testing.T) {
	b, matcher := newOwnerHost(t)
	b.extra[ownerOverlayPath] = "enterprise:\n  network:\n    https_proxy: http://proxy.example.invalid:8080\n"
	matcher.set(map[string][]string{}, nil)
	path := b.ownerDir(1, ownerConfig(t, b.testHost))
	requireOK(t, b.apply(path))
	installed := b.installedConfig()
	before := b.ownerState()
	matcher.set(map[string][]string{"1001": {"engineering"}}, nil)
	b.env.DeferRestart = true
	serviceCalls := len(b.services.calls)
	result := b.apply(path)
	requireError(t, result, string(enterprisebundle.CodeRestartDeferred))
	if result.ExitCode != enterprisestatus.BusyExitCode(b.env.GOOS) {
		t.Fatalf("deferred owner repeat exit = %d", result.ExitCode)
	}
	if b.installedConfig() != installed || b.ownerState().Owner != before.Owner || gatewayTouched(b.testHost, serviceCalls) {
		t.Fatal("deferred owner repeat changed the config, owner, or gateway")
	}
}

// An ensure in bundle mode decides the owner again: a changed owner is
// applied through the transaction and recorded; a lookup failure keeps the
// owner (sticky); a failed apply keeps the previous owner.
func TestOwnerChangeAppliesKeepsAndRollsBack(t *testing.T) {
	b, m := newOwnerHost(t)
	b.mapPromotedBundleOwners(1)
	requireOK(t, b.apply(b.ownerDir(1, ownerConfig(t, b.testHost))))

	// The directory stops answering: the owner stays.
	m.set(nil, errors.New("sssd: timed out"))
	r := b.run(Options{Action: ActionEnsure, Reason: OwnerReselectReason})
	requireOK(t, r)
	if owner := b.ownerState(); owner.Owner != "engineering" || owner.Provisional || owner.Uncertain != 1 || owner.Retry == nil {
		t.Fatalf("after a lookup failure: owner state = %+v", owner)
	}
	if !assetPolicyEnabled(t, b.installedConfig()) {
		t.Fatal("a lookup failure lowered the machine settings")
	}

	// alice leaves eng: the machine falls back to the default policy.
	m.set(map[string][]string{}, nil)
	r = b.run(Options{Action: ActionEnsure, Reason: OwnerReselectReason})
	requireOK(t, r)
	owner := b.ownerState()
	if owner.Owner != "" || owner.Overlay != "" || owner.Provisional || owner.Reason != enterprisebundle.OwnerReasonReselect {
		t.Fatalf("after the owner change: owner state = %+v", owner)
	}
	if assetPolicyEnabled(t, b.installedConfig()) {
		t.Fatal("after the owner change the asset policy remained enabled")
	}
	current, _, err := b.env.currentBundleConfig(b.env.bundleStore())
	if err != nil || string(current) != b.installedConfig() {
		t.Fatalf("current bundle config differs from the installed config after the change: %v", err)
	}

	// The gateway rejects the next owner's config: the owner stays.
	m.set(map[string][]string{"1001": {"engineering"}}, nil)
	b.reloadError = "refused by the test"
	r = b.run(Options{Action: ActionEnsure, Reason: OwnerReselectReason})
	if r.OK {
		t.Fatalf("a rejected owner config succeeded: %+v", r)
	}
	if !slices.ContainsFunc(r.Warnings, func(w enterprisestatus.Message) bool { return w.Code == codeOwnerApplyFailed }) {
		t.Fatalf("no owner_apply_failed warning: %+v", r.Warnings)
	}
	if owner := b.ownerState(); owner.Owner != "" {
		t.Fatalf("a failed owner change was recorded: %+v", owner)
	}
	b.reloadError = ""
	if assetPolicyEnabled(t, b.installedConfig()) {
		t.Fatal("after the rollback the asset policy remained enabled")
	}
	events := b.ownerChangeEvents()
	failed := slices.ContainsFunc(events, func(ev enterprisestatus.ChangeEvent) bool {
		return ev.Outcome == enterprisestatus.ChangeFailed && ev.ReasonCode == codeOwnerApplyFailed
	})
	if !failed {
		t.Fatalf("no failed owner change event: %+v", events)
	}
}

// Retry backoff for an uncertain owner must not delay a newly proven higher
// owner when the enrolled population has not changed.
func TestProvenHigherOwnerBypassesUncertainRetryBackoff(t *testing.T) {
	b, matcher := newOwnerHost(t)
	matcher.set(map[string][]string{}, nil)
	b.mapPromotedBundleOwners(1)
	requireOK(t, b.apply(b.ownerDir(1, ownerConfig(t, b.testHost))))
	st := b.ownerState()
	if st == nil || st.Owner != "" {
		t.Fatalf("initial owner = %+v, want default", st)
	}
	st.Provisional, st.Uncertain = true, 1
	st.Retry = &enterprisebundle.OwnerRetry{Attempts: 1, NotBefore: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
	if err := b.env.bundleStore().SaveOwnerState(st); err != nil {
		t.Fatal(err)
	}
	matcher.set(nil, errors.New("directory temporarily unavailable"))
	requireOK(t, b.run(Options{Action: ActionEnsure}))
	if unchanged := b.ownerState(); unchanged.Retry == nil || unchanged.Retry.Attempts != 1 || unchanged.Owner != "" {
		t.Fatalf("unchanged uncertainty retried before backoff: %+v", unchanged)
	}
	matcher.set(map[string][]string{"1001": {"engineering"}}, nil)
	requireOK(t, b.run(Options{Action: ActionEnsure}))
	if got := b.ownerState(); got.Owner != "engineering" || got.Provisional || !assetPolicyEnabled(t, b.installedConfig()) {
		t.Fatalf("higher proven owner delayed by retry backoff: %+v", got)
	}
}

func TestUnreadableOwnerPopulationKeepsLastKnownState(t *testing.T) {
	b, _ := newOwnerHost(t)
	b.mapPromotedBundleOwners(1)
	requireOK(t, b.apply(b.ownerDir(1, ownerConfig(t, b.testHost))))
	before := b.ownerState()
	if before == nil || before.PopulationDigest == "" {
		t.Fatalf("owner state before outage = %+v", before)
	}
	before.Provisional, before.Uncertain = true, 1
	before.Retry = &enterprisebundle.OwnerRetry{Attempts: 2, NotBefore: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
	if err := b.env.bundleStore().SaveOwnerState(before); err != nil {
		t.Fatal(err)
	}
	manifest := b.env.P(b.env.Layout.ManifestPath)
	if err := os.WriteFile(manifest, []byte("targets: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	requireOK(t, b.run(Options{Action: ActionEnsure}))
	after := b.ownerState()
	if after.PopulationDigest != before.PopulationDigest || after.Enrolled != before.Enrolled ||
		!reflect.DeepEqual(after.Retry, before.Retry) || after.Owner != before.Owner {
		t.Fatalf("unreadable population rewrote owner state: before %+v, after %+v", before, after)
	}
}

// A new bundle the gateway does not confirm rolls back to the last good
// bundle; its owner decision stays pending and never becomes current.
func TestBundleApplyRollbackKeepsTheOwner(t *testing.T) {
	b, _ := newOwnerHost(t)
	b.mapPromotedBundleOwners(1)
	requireOK(t, b.apply(b.ownerDir(1, ownerConfig(t, b.testHost))))
	before := b.installedConfig()
	b.mapPromotedBundleOwners(2)
	b.reloadError = "refused by the test"
	next := strings.Replace(ownerConfig(t, b.testHost), "rule_pack: default", "rule_pack: strict", 1)
	r := b.apply(b.ownerDir(2, next))
	b.reloadError = ""
	if r.OK {
		t.Fatalf("a rejected bundle succeeded")
	}
	if b.installedConfig() != before {
		t.Fatal("the rollback did not put the last good effective config back")
	}
	owner := b.ownerState()
	if owner == nil || owner.BundleID != bundleID(1) || owner.Owner != "engineering" {
		t.Fatalf("owner state after the rollback = %+v", owner)
	}
}
