// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/fleet"
)

func TestFleetCredentialTransportRequestCancellationDoesNotRejectConfig(t *testing.T) {
	fixture := newSidecarV8BootstrapFixture(t, 9, "")
	raw := []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\ngateway:\n  api_port: %d\nfleet:\n  enabled: true\n  allow_key_over_http: true\n", fixture.dataDir, freePort(t)))
	if err := os.WriteFile(fixture.configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadRuntimeV8File(fixture.configPath)
	if err != nil {
		t.Fatal(err)
	}
	s := fixture.sidecar
	s.publishConfig(cfg)
	if bound, err := s.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw); err != nil || !bound {
		t.Fatalf("bootstrap = %t, %v", bound, err)
	}
	mgr := newConfigManagerWithSnapshot(fixture.configPath, cfg, fixture.logger, s.health,
		s.observabilityV8ActivePlanDigest(), s.applyConfigReloadSnapshot)
	mgr.bindInitialObservabilityV8Plan(s.observabilityV8ActivePlan())
	s.configMgr = mgr
	if err := mgr.Reload(t.Context(), "test_startup"); err != nil {
		t.Fatal(err)
	}
	if _, err := configwrite.Apply(t.Context(), fixture.configPath,
		[]configwrite.Change{{Path: "fleet.allow_key_over_http", Value: false}},
		configwrite.Options{Actor: "cli:test"}); err != nil {
		t.Fatal(err)
	}
	requestCtx, cancel := context.WithCancel(t.Context())
	cancel()
	settings := s.fleetCredentialTransportSource(t.Context(), true)(requestCtx)
	if settings.AllowKeyOverHTTP || mgr.configRejected() || s.currentConfig().Fleet.AllowKeyOverHTTP {
		t.Fatalf("canceled request left config unapplied or rejected: settings=%+v live=%+v rejected=%t",
			settings, s.currentConfig().Fleet, mgr.configRejected())
	}
	if got := s.health.Snapshot().Config.State; got == StateError {
		t.Fatal("canceled request marked configuration unhealthy")
	}
}

func TestFleetCredentialTransportDeniedOnRejectedReload(t *testing.T) {
	s := &Sidecar{}
	s.publishConfig(&config.Config{Fleet: config.FleetConfig{AllowKeyOverHTTP: true, TrustProxyHeaders: true}})
	mgr := &ConfigManager{}
	s.configMgr = mgr
	for _, mode := range []string{"managed", "substrate"} {
		t.Run(mode, func(t *testing.T) {
			mgr.mu.Lock()
			mgr.rejected = true
			mgr.mu.Unlock()
			if got := s.fleetCredentialTransportSource(t.Context(), false)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
				t.Fatalf("rejected reload retained TLS exception: %+v", got)
			}
			mgr.mu.Lock()
			mgr.rejected = false
			mgr.mu.Unlock()
			if got := s.fleetCredentialTransportSource(t.Context(), false)(t.Context()); !got.AllowKeyOverHTTP || !got.TrustProxyHeaders {
				t.Fatalf("accepted reload did not restore TLS exception: %+v", got)
			}
		})
	}
}

func TestFleetCredentialTransportSubstrateSourceRefusalDeniesException(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("config_version: 9\ndeployment_mode: managed_enterprise\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	running := &config.Config{ConfigVersion: 9, Fleet: config.FleetConfig{
		AllowKeyOverHTTP: true, TrustProxyHeaders: true,
	}}
	running.Substrate.Enabled = true
	mgr := newConfigManagerWithSnapshot(path, running, nil, nil, "", nil)
	s := &Sidecar{}
	s.publishConfig(running)
	s.configMgr = mgr
	if err := mgr.Reload(t.Context(), "substrate_config_watch"); err == nil {
		t.Fatal("deployment mode edit was accepted")
	}
	if !mgr.configRejected() {
		t.Fatal("source refusal left the Fleet TLS exception available")
	}
	if got := s.fleetCredentialTransportSource(t.Context(), false)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("source refusal retained Fleet TLS exception: %+v", got)
	}
}

func TestFleetCredentialTransportManagedAdmissionRefusalDeniesException(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	oldRaw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nfleet:\n  enabled: true\n  allow_key_over_http: true\n  trust_proxy_headers: true\n")
	newRaw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nfleet:\n  enabled: true\n  allow_key_over_http: false\n  trust_proxy_headers: false\n")
	if err := os.WriteFile(path, oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	recordStandaloneStartupGeneration(t, path)
	state, err := configwrite.ReadGenerationState(path)
	if err != nil {
		t.Fatal(err)
	}
	running := &config.Config{ConfigVersion: 9, DeploymentMode: "managed_enterprise", Fleet: config.FleetConfig{
		Enabled: true, AllowKeyOverHTTP: true, TrustProxyHeaders: true,
	}}
	mgr := newConfigManagerWithSnapshot(path, running, nil, nil, "", nil)
	mgr.appliedRaw = oldRaw
	mgr.appliedGeneration = state.Generation
	mgr.appliedGenerationKnown = true
	s := &Sidecar{}
	s.publishConfig(running)
	s.configMgr = mgr
	if err := os.WriteFile(path, newRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRecordedGeneration(t.Context(), "api:policy_reload"); err == nil {
		t.Fatal("unrecorded managed edit was accepted")
	}
	if !mgr.configRejected() {
		t.Fatal("unrecorded managed edit did not mark config rejected")
	}
	if got := s.fleetCredentialTransportSource(t.Context(), false)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("unrecorded managed edit retained Fleet TLS exception: %+v", got)
	}
}

func TestFleetCredentialTransportManagedMissingGenerationDeniesException(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nfleet:\n  enabled: true\n  allow_key_over_http: true\n  trust_proxy_headers: true\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	recordStandaloneStartupGeneration(t, path)
	state, err := configwrite.ReadGenerationState(path)
	if err != nil {
		t.Fatal(err)
	}
	running := &config.Config{ConfigVersion: 9, DeploymentMode: "managed_enterprise", Fleet: config.FleetConfig{
		Enabled: true, AllowKeyOverHTTP: true, TrustProxyHeaders: true,
	}}
	mgr := newConfigManagerWithSnapshot(path, running, nil, nil, "", nil)
	mgr.appliedRaw = raw
	mgr.appliedGeneration = state.Generation
	mgr.appliedGenerationKnown = true
	s := &Sidecar{}
	s.publishConfig(running)
	s.configMgr = mgr
	if err := os.Remove(configwrite.GenerationPath(path)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRecordedGeneration(t.Context(), "api:policy_reload"); err == nil {
		t.Fatal("missing generation record was accepted")
	}
	if !mgr.configRejected() {
		t.Fatal("missing generation record did not mark config rejected")
	}
	if got := s.fleetCredentialTransportSource(t.Context(), false)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("missing generation record retained Fleet TLS exception: %+v", got)
	}
}

func TestFleetCredentialTransportAPILifetimeCancellationStopsReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("config_version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	running := &config.Config{Fleet: config.FleetConfig{AllowKeyOverHTTP: true, TrustProxyHeaders: true}}
	mgr := newConfigManagerWithSnapshot(path, running, nil, nil, "", nil)
	entered := make(chan struct{})
	resume := make(chan struct{})
	calls := 0
	mgr.readSnapshot = func(string) (configFileSnapshot, error) {
		calls++
		if calls == 1 {
			close(entered)
			<-resume
		}
		return configFileSnapshot{}, configSnapshotChangedError{}
	}
	s := &Sidecar{}
	s.publishConfig(running)
	s.configMgr = mgr
	apiCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan fleet.CredentialTransportSettings, 1)
	go func() {
		done <- s.fleetCredentialTransportSource(apiCtx, true)(t.Context())
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reload did not begin")
	}
	cancel()
	close(resume)
	select {
	case got := <-done:
		if got.AllowKeyOverHTTP || got.TrustProxyHeaders {
			t.Fatalf("stopped API retained Fleet TLS exception: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload did not stop with the API")
	}
	if calls != 1 {
		t.Fatalf("stopped API retried config read %d times, want one", calls)
	}
}

func TestFleetCredentialTransportRestartModeStopsAPIAndDeniesException(t *testing.T) {
	fixture := newSidecarV8BootstrapFixture(t, 9, "")
	oldPort := freePort(t)
	newPort := freePort(t)
	for newPort == oldPort {
		newPort = freePort(t)
	}
	raw := func(port int) []byte {
		return []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\ngateway:\n  api_port: %d\n  config_reload:\n    mode: restart\nfleet:\n  enabled: true\n  allow_key_over_http: true\n  trust_proxy_headers: true\nobservability: {}\n", fixture.dataDir, port))
	}
	if err := os.WriteFile(fixture.configPath, raw(oldPort), 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := config.LoadRuntimeV8File(fixture.configPath)
	if err != nil {
		t.Fatal(err)
	}
	s := fixture.sidecar
	s.publishConfig(initial)
	if bound, err := s.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw(oldPort)); err != nil || !bound {
		t.Fatalf("bootstrap bound=%t err=%v", bound, err)
	}
	mgr := newConfigManagerWithSnapshot(fixture.configPath, initial, fixture.logger, s.health,
		s.observabilityV8ActivePlanDigest(), s.applyConfigReloadSnapshot)
	mgr.bindInitialObservabilityV8Plan(s.observabilityV8ActivePlan())
	s.configMgr = mgr
	if err := mgr.Reload(t.Context(), "test_startup"); err != nil {
		t.Fatal(err)
	}
	apiCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.setRunCancel(cancel)
	defer s.setRunCancel(nil)
	helperCalled := false
	previousHelper := launchConfigRestartHelper
	launchConfigRestartHelper = func() error { helperCalled = true; return nil }
	t.Cleanup(func() { launchConfigRestartHelper = previousHelper })
	if err := os.WriteFile(fixture.configPath, raw(newPort), 0o600); err != nil {
		t.Fatal(err)
	}
	got := s.fleetCredentialTransportSource(apiCtx, true)(t.Context())
	if !helperCalled || apiCtx.Err() == nil {
		t.Fatalf("restart did not stop API: helper=%t err=%v", helperCalled, apiCtx.Err())
	}
	if got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("restart retained Fleet TLS exception: %+v", got)
	}
}

func TestFleetCredentialTransportDeniesStoppedAPIAndStatError(t *testing.T) {
	s := &Sidecar{}
	s.publishConfig(&config.Config{Fleet: config.FleetConfig{AllowKeyOverHTTP: true, TrustProxyHeaders: true}})
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if got := s.fleetCredentialTransportSource(stopped, false)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("stopped API retained TLS exception: %+v", got)
	}
	s.configMgr = &ConfigManager{path: filepath.Join(t.TempDir(), "missing.yaml")}
	if got := s.fleetCredentialTransportSource(t.Context(), true)(t.Context()); got.AllowKeyOverHTTP || got.TrustProxyHeaders {
		t.Fatalf("stat error retained TLS exception: %+v", got)
	}
}

func TestFleetStartupSettingsAreRestartRequiredInGateway(t *testing.T) {
	for _, tc := range []struct {
		path   string
		change func(*config.Config)
	}{
		{"fleet.auto_register", func(c *config.Config) { c.Fleet.AutoRegister = true }},
		{"fleet.verdict_cache_size", func(c *config.Config) { c.Fleet.VerdictCacheSize = 256 }},
	} {
		t.Run(tc.path, func(t *testing.T) {
			running := &config.Config{}
			next := &config.Config{}
			tc.change(next)
			diff := diffConfigs(running, next)
			if len(diff.RestartRequired) != 1 || diff.RestartRequired[0] != tc.path {
				t.Fatalf("restart paths = %v", diff.RestartRequired)
			}
			held := holdRestartRequired(running, next, diff.RestartRequired)
			if held == nil || len(diffConfigs(running, held).Changed) != 0 {
				t.Fatalf("restart setting was not held at running value: %+v", held)
			}
		})
	}
}
