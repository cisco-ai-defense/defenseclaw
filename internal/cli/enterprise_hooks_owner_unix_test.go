// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
)

const ownerTestBundleID = "b-01J9ZK3Q4R5S6T7V8W9X0Y1Z2A"

func ownerTestConfig() *config.Config {
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = "standalone"
	cfg.Enterprise.OwnerSelection = config.EnterpriseOwnerSelectionConfig{Population: "enrolled",
		Overlays: map[string]string{"eng-strict": "policies/machine/eng-strict.yaml"}}
	cfg.Guardrail.ProfileSelection = "priority"
	cfg.Guardrail.DefaultProfile = "default"
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"default": {}, "engineering": {Priority: 1, MachineOverlay: "eng-strict"},
	}
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{{Profile: "engineering", Match: config.ProfileMatch{Groups: []string{"eng"}}}}
	return cfg
}

type ownerTestMatcher map[string][]string

func (m ownerTestMatcher) Match(_ context.Context, a enterpriseowner.Account) (enterpriseowner.Match, error) {
	return enterpriseowner.Match{Profiles: m[a.ID]}, nil
}

type ownerUncertainMatcher struct{}

func (ownerUncertainMatcher) Match(context.Context, enterpriseowner.Account) (enterpriseowner.Match, error) {
	return enterpriseowner.Match{Uncertain: true}, nil
}

// ownerTestStore is a store with a current bundle and, when owner is set,
// a committed owner decision for it.
func ownerTestStore(t *testing.T, owner *enterprisebundle.OwnerState) *enterprisebundle.Store {
	t.Helper()
	dir := t.TempDir()
	store := enterprisebundle.NewStore(filepath.Join(dir, "bundles"), filepath.Join(dir, "lifecycle"))
	if err := os.MkdirAll(store.LifecycleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	state := map[string]any{"schema_version": 1, "floor": 3, "current": map[string]any{
		"bundle_id": ownerTestBundleID, "version": 3, "manifest_sha256": strings.Repeat("c", 64),
		"dir": enterprisebundle.VersionDirName(3, ownerTestBundleID)}}
	data, _ := json.Marshal(state)
	if err := os.WriteFile(store.StatePath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if owner != nil {
		if err := store.SaveOwnerState(owner); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func ownerTestSeams(t *testing.T, store *enterprisebundle.Store, matcher enterpriseowner.Matcher) (signal *string) {
	t.Helper()
	oldStore, oldMatcher, oldWrite := enterpriseHooksOwnerStore, enterpriseHooksOwnerMatcher, enterpriseHooksOwnerWriteSignal
	t.Cleanup(func() {
		enterpriseHooksOwnerStore, enterpriseHooksOwnerMatcher, enterpriseHooksOwnerWriteSignal = oldStore, oldMatcher, oldWrite
	})
	written := ""
	enterpriseHooksOwnerStore = func() (*enterprisebundle.Store, error) { return store, nil }
	enterpriseHooksOwnerMatcher = func(*config.Config) (enterpriseowner.Matcher, error) { return matcher, nil }
	enterpriseHooksOwnerWriteSignal = func(path string, data []byte) error {
		written = path
		return nil
	}
	return &written
}

func ownerTestManifest() enterprisehooks.Manifest {
	uid := 1001
	return enterprisehooks.Manifest{Version: 1, Targets: []enterprisehooks.ManifestTarget{{User: "alice", UID: &uid, Connector: "codex"}}}
}

// Off (strictest, or no overlay), the enumerator's owner check reads no
// store, builds no matcher, writes nothing and starts no goroutine.
func TestEnumeratorOwnerCheckIsOffWithoutOwnerSelection(t *testing.T) {
	oldStore, oldMatcher, oldWrite := enterpriseHooksOwnerStore, enterpriseHooksOwnerMatcher, enterpriseHooksOwnerWriteSignal
	t.Cleanup(func() {
		enterpriseHooksOwnerStore, enterpriseHooksOwnerMatcher, enterpriseHooksOwnerWriteSignal = oldStore, oldMatcher, oldWrite
	})
	enterpriseHooksOwnerStore = func() (*enterprisebundle.Store, error) {
		t.Fatal("the owner check read the bundle store while owner selection is off")
		return nil, nil
	}
	enterpriseHooksOwnerMatcher = func(*config.Config) (enterpriseowner.Matcher, error) {
		t.Fatal("the owner check built a matcher while owner selection is off")
		return nil, nil
	}
	enterpriseHooksOwnerWriteSignal = func(string, []byte) error {
		t.Fatal("the owner check wrote a signal while owner selection is off")
		return nil
	}
	strictest := ownerTestConfig()
	strictest.Guardrail.ProfileSelection = "strictest"
	noOverlay := ownerTestConfig()
	noOverlay.Enterprise.OwnerSelection.Overlays = nil
	before := runtime.NumGoroutine()
	for _, cfg := range []*config.Config{strictest, noOverlay, {}} {
		if enterpriseHooksOwnerCheck(context.Background(), io.Discard, cfg, "/etc/defenseclaw/hook-guardian/targets.yaml", ownerTestManifest()) {
			t.Fatal("the owner check asked for a reselect while owner selection is off")
		}
	}
	time.Sleep(10 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines %d -> %d while owner selection is off", before, after)
	}
}

func TestEnumeratorOwnerCheckAsksForAChangedOwner(t *testing.T) {
	current := &enterprisebundle.OwnerState{SchemaVersion: 1, BundleID: ownerTestBundleID, BundleVersion: 3,
		ManifestSHA256: strings.Repeat("c", 64), Owner: "", Reason: enterprisebundle.OwnerReasonBundleApply,
		PopulationDigest: enterpriseowner.PopulationDigest(enterpriseowner.ManifestAccounts(ownerTestManifest())), Enrolled: 1}
	store := ownerTestStore(t, current)
	// alice is now in eng: engineering outranks the default.
	signal := ownerTestSeams(t, store, ownerTestMatcher{"1001": {"engineering"}})
	manifestPath := filepath.Join(t.TempDir(), "targets.yaml")
	if !enterpriseHooksOwnerCheck(context.Background(), io.Discard, ownerTestConfig(), manifestPath, ownerTestManifest()) {
		t.Fatal("a changed owner did not ask for a reselect")
	}
	if *signal != filepath.Join(filepath.Dir(manifestPath), OwnerReselectSignalName) {
		t.Fatalf("signal written to %q", *signal)
	}
	// The same owner asks for nothing.
	*signal = ""
	ownerTestSeams(t, store, ownerTestMatcher{})
	if enterpriseHooksOwnerCheck(context.Background(), io.Discard, ownerTestConfig(), manifestPath, ownerTestManifest()) {
		t.Fatal("an unchanged owner asked for a reselect")
	}
}

func TestEnumeratorHigherProvenOwnerBypassesRetryBackoff(t *testing.T) {
	now := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	current := &enterprisebundle.OwnerState{SchemaVersion: 1, BundleID: ownerTestBundleID, BundleVersion: 3,
		ManifestSHA256: strings.Repeat("c", 64), Owner: "", Reason: enterprisebundle.OwnerReasonBundleApply,
		PopulationDigest: enterpriseowner.PopulationDigest(enterpriseowner.ManifestAccounts(ownerTestManifest())),
		Enrolled:         1, Uncertain: 1, Provisional: true,
		Retry: &enterprisebundle.OwnerRetry{Attempts: 1, NotBefore: now.Add(time.Hour).Format(time.RFC3339Nano)}}
	store := ownerTestStore(t, current)
	signal := ownerTestSeams(t, store, ownerTestMatcher{"1001": {"engineering"}})
	oldNow := enterpriseHooksOwnerNow
	t.Cleanup(func() { enterpriseHooksOwnerNow = oldNow })
	enterpriseHooksOwnerNow = func() time.Time { return now }
	if !enterpriseHooksOwnerCheck(context.Background(), io.Discard, ownerTestConfig(), filepath.Join(t.TempDir(), "targets.yaml"), ownerTestManifest()) || *signal == "" {
		t.Fatal("a newly proven higher owner was delayed by an unrelated retry backoff")
	}
	ownerTestSeams(t, store, ownerUncertainMatcher{})
	if enterpriseHooksOwnerCheck(context.Background(), io.Discard, ownerTestConfig(), filepath.Join(t.TempDir(), "targets.yaml"), ownerTestManifest()) {
		t.Fatal("unchanged uncertainty woke the lifecycle before retry due time")
	}
}
