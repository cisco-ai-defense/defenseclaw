// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const aiDiscoveryLifecycleTestTimeout = 5 * time.Second

func awaitAIDiscoverySignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(aiDiscoveryLifecycleTestTimeout):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func awaitAIDiscoveryResult(t *testing.T, ch <-chan error, label string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(aiDiscoveryLifecycleTestTimeout):
		t.Fatalf("timed out waiting for %s", label)
		return nil
	}
}

func newGatewayLifecycleDiscovery(t *testing.T) *inventory.ContinuousDiscoveryService {
	t.Helper()
	homeDir := t.TempDir()
	return inventory.NewContinuousDiscoveryServiceWithOptions(inventory.AIDiscoveryOptions{
		DataDir:         t.TempDir(),
		HomeDir:         homeDir,
		ScanRoots:       []string{homeDir},
		ScanInterval:    time.Hour,
		ProcessInterval: time.Hour,
	}, nil)
}

func TestSidecarLateAIDefense2EnvConfigRefreshesAgentInstalls(t *testing.T) {
	if managed.IsStandaloneProfile(managed.DefaultEnterpriseProfile(runtime.GOOS)) {
		t.Skip("Secure Client is unavailable on this OS")
	}
	// Loading a Secure Client profile turns on strict hook contract
	// resolution for the whole process; later tests expect it off.
	t.Cleanup(func() { connector.SetStrictHookContractResolution(false) })
	withAvcAgentGate(t, false)
	t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
	fixture := newSidecarV8BootstrapFixture(t, 8, "")
	const endpoint = "https://127.0.0.1:1"
	raw := []byte(fmt.Sprintf(
		"config_version: 8\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: secure_client\ndata_dir: %q\nobservability: {}\ncisco_ai_defense:\n  endpoint: %q\n",
		fixture.dataDir, endpoint,
	))
	if err := os.WriteFile(fixture.configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := config.LoadRuntimeV8InspectionCandidateFromBytes(fixture.configPath, raw)
	if err != nil {
		t.Fatal(err)
	}
	sidecar := fixture.sidecar
	sidecar.publishConfig(initial)
	if bound, err := sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw); err != nil || !bound {
		t.Fatalf("bootstrap bound=%t error=%v", bound, err)
	}
	manager := newConfigManagerWithSnapshot(fixture.configPath, initial, nil, sidecar.health,
		sidecar.observabilityV8ActivePlanDigest(), sidecar.applyConfigReloadSnapshot)
	manager.bindInitialObservabilityV8Plan(sidecar.observabilityV8ActivePlan())
	// The managed config fixture lives in a test-owned directory. Keep the
	// real reload and env overlay while decoding the candidate as a test user.
	manager.loadSnapshot = config.LoadRuntimeV8InspectionCandidateFromBytes
	envPath := filepath.Join(fixture.dataDir, "env_config.json")
	manager.SetEnvConfigPath(envPath)

	home := t.TempDir()
	binary := "dc-avc-refresh-claude"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if err := os.WriteFile(filepath.Join(home, binary), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home+string(os.PathListSeparator)+os.Getenv("PATH"))
	discovery := inventory.NewContinuousDiscoveryServiceWithOptions(inventory.AIDiscoveryOptions{
		Enabled: true, ManagedEnterprise: true, SecureClient: true,
		DataDir: fixture.dataDir, HomeDir: home, HomeDirs: []string{home}, ScanRoots: []string{home},
		ScanInterval: time.Hour, ProcessInterval: time.Hour, PublishJitter: time.Nanosecond,
	}, []inventory.AISignature{{
		ID: "claudecode", Vendor: "Anthropic", Category: inventory.SignalSupportedConnector,
		SupportedConnector: "claudecode", BinaryNames: []string{binary},
	}})
	sidecar.swapAIDiscovery(discovery)
	discovery.SetAgentInstallCollection(avcAgentActive)
	ctx, cancel := context.WithCancel(t.Context())
	reports := make(chan inventory.AIDiscoveryReport, 1)
	discovery.AddReportObserver(func(_ context.Context, report inventory.AIDiscoveryReport) {
		select {
		case reports <- report:
		case <-ctx.Done():
		}
	})
	done := make(chan error, 1)
	go func() { done <- discovery.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := awaitAIDiscoveryResult(t, done, "discovery shutdown"); !errors.Is(err, context.Canceled) {
			t.Errorf("discovery shutdown error = %v", err)
		}
	})
	select {
	case first := <-reports:
		if first.Summary.Source != "startup" || first.AgentInstallsCollected {
			t.Fatalf("expected startup scan with install collection off, got source=%q collected=%t",
				first.Summary.Source, first.AgentInstallsCollected)
		}
	case <-time.After(aiDiscoveryLifecycleTestTimeout):
		t.Fatal("startup discovery scan did not finish")
	}
	avcAgentCMID.Seed(testAvcAgentCMID)
	if err := os.WriteFile(envPath, []byte(`{"cisco_ai_defense_endpoint":"`+endpoint+`","ai_defense_generation":"2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(ctx, "fsnotify:env_config"); err != nil {
		t.Fatal(err)
	}
	if !sidecar.currentConfig().AIDefense2() || sidecar.aiDiscoverySnapshot() != discovery {
		t.Fatal("AID 2.0 did not enable on the live discovery service")
	}
	select {
	case refreshed := <-reports:
		if refreshed.Summary.Source != "config_reload" || !refreshed.AgentInstallsCollected || refreshed.Summary.Errors != 0 {
			t.Fatalf("incomplete install refresh: summary=%+v collected=%t", refreshed.Summary, refreshed.AgentInstallsCollected)
		}
		want := avcagentid.ProductSurfaceID(testAvcAgentCMID, "claudecode")
		if got := resolveProductSurface("claudecode"); got.ID != want || got.Resolution != avcagentid.Resolved {
			t.Fatalf("Claude Code surface after reload = %+v, want resolved %q", got, want)
		}
	case <-time.After(aiDiscoveryLifecycleTestTimeout):
		t.Fatal("enabling AID 2.0 did not trigger discovery")
	}
}

func TestSidecarAIDiscoveryClaimPreventsActiveCloseButRetiresCoalescedService(t *testing.T) {
	first := newGatewayLifecycleDiscovery(t)
	second := newGatewayLifecycleDiscovery(t)
	third := newGatewayLifecycleDiscovery(t)
	sidecar := &Sidecar{aiDiscovery: first}

	claimedService, firstRun, ok := sidecar.claimAIDiscoveryRun()
	if !ok || claimedService != first || firstRun == nil {
		t.Fatal("sidecar did not atomically claim the active discovery service")
	}
	if old := sidecar.swapAIDiscovery(second); old != first {
		t.Fatalf("first swap returned %p, want %p", old, first)
	}
	if closed, err := first.CloseIfNeverStarted(); err != nil || closed {
		t.Fatalf("claimed first service close = (%v, %v), want (false, nil)", closed, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := firstRun(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("first service Run error = %v, want context.Canceled", err)
	}

	// Simulate a second reload arriving before the restart worker claims the
	// intermediate generation. The swap exposes third and the unclaimed second
	// generation can be closed immediately instead of leaking inventory.db.
	if old := sidecar.swapAIDiscovery(third); old != second {
		t.Fatalf("coalesced swap returned %p, want intermediate %p", old, second)
	}
	if closed, err := second.CloseIfNeverStarted(); err != nil || !closed {
		t.Fatalf("intermediate close = (%v, %v), want (true, nil)", closed, err)
	}
	if _, err := second.InventoryStore().SchemaVersion(); err == nil {
		t.Fatal("intermediate inventory store still accepted queries after retirement")
	}
	if closed, err := third.CloseIfNeverStarted(); err != nil || !closed {
		t.Fatalf("test cleanup close = (%v, %v), want (true, nil)", closed, err)
	}
}

func TestRunAIDiscoveryReturnsAfterInventoryStoreCloses(t *testing.T) {
	service := newGatewayLifecycleDiscovery(t)
	store := service.InventoryStore()
	sidecar := &Sidecar{
		cfg:         config.DefaultConfig(),
		health:      NewSidecarHealth(),
		aiDiscovery: service,
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sidecar.runAIDiscovery(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("runAIDiscovery error = %v, want context.Canceled", err)
	}
	if _, err := store.SchemaVersion(); err == nil {
		t.Fatal("runAIDiscovery returned before inventory store closed")
	}
}

func TestRunRestartableWaitsForShutdownAndPreservesError(t *testing.T) {
	sidecar := &Sidecar{}
	restart := make(chan struct{}, 1)
	entered := make(chan struct{})
	cancelObserved := make(chan struct{})
	releaseShutdown := make(chan struct{})
	wantErr := errors.New("inventory close failed")

	run := func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		close(cancelObserved)
		<-releaseShutdown
		return wantErr
	}
	outerCtx, outerCancel := context.WithCancel(context.Background())
	defer outerCancel()
	done := make(chan error, 1)
	go func() { done <- sidecar.runRestartable(outerCtx, "ai discovery", restart, run) }()
	awaitAIDiscoverySignal(t, entered, "first run startup")
	restart <- struct{}{}
	awaitAIDiscoverySignal(t, cancelObserved, "first run cancellation")

	select {
	case err := <-done:
		t.Fatalf("runRestartable returned before shutdown completed: %v", err)
	default:
	}
	close(releaseShutdown)
	if err := awaitAIDiscoveryResult(t, done, "shutdown error"); !errors.Is(err, wantErr) {
		t.Fatalf("runRestartable error = %v, want %v", err, wantErr)
	}
}

func TestRunRestartableStartsReplacementOnlyAfterCanceledRunStops(t *testing.T) {
	sidecar := &Sidecar{}
	restart := make(chan struct{}, 1)
	firstEntered := make(chan struct{})
	firstCanceled := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondEntered := make(chan struct{})
	calls := 0

	run := func(ctx context.Context) error {
		calls++
		if calls == 1 {
			close(firstEntered)
			<-ctx.Done()
			close(firstCanceled)
			<-releaseFirst
			return ctx.Err()
		}
		close(secondEntered)
		<-ctx.Done()
		return ctx.Err()
	}
	outerCtx, outerCancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sidecar.runRestartable(outerCtx, "ai discovery", restart, run) }()
	awaitAIDiscoverySignal(t, firstEntered, "first run startup")
	restart <- struct{}{}
	awaitAIDiscoverySignal(t, firstCanceled, "first run cancellation")
	select {
	case <-secondEntered:
		t.Fatal("replacement started before canceled run completed")
	default:
	}
	close(releaseFirst)
	awaitAIDiscoverySignal(t, secondEntered, "replacement startup")
	outerCancel()
	if err := awaitAIDiscoveryResult(t, done, "replacement shutdown"); !errors.Is(err, context.Canceled) {
		t.Fatalf("runRestartable shutdown error = %v, want context.Canceled", err)
	}
}
