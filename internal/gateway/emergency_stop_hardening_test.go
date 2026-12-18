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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/pipeline"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
)

// A request no verified subject vouches for (an OSS sandbox hook) matches
// user- and group-scoped stops: it cannot prove it is not the stopped user.
func TestEmergencyStopRequestWithoutSubjectFailsClosedOnUserAndGroupScopes(t *testing.T) {
	sandboxCtx := sandboxauth.WithRequest(context.Background(), sandboxauth.Binding{ID: "b1", Connector: "claudecode"}, nil)
	req := buildEmergencyStopRequestContext(sandboxCtx, emergencystop.SurfaceHook, "claudecode", nil, nil, nil, "", "", false)
	if !req.UnverifiedUser || !req.GroupsUnresolved {
		t.Fatalf("no subject: UnverifiedUser=%v GroupsUnresolved=%v, want both true", req.UnverifiedUser, req.GroupsUnresolved)
	}
	//nolint:staticcheck // a nil context is the path under test.
	if nilReq := buildEmergencyStopRequestContext(nil, emergencystop.SurfaceHook, "claudecode", nil, nil, nil, "", "", false); !nilReq.UnverifiedUser || !nilReq.GroupsUnresolved {
		t.Fatalf("nil context: %+v", nilReq)
	}
	verified := buildEmergencyStopRequestContext(withVerifiedSubject(context.Background(), VerifiedSubject{
		IDKind: "posix_uid", UserID: "1042", UserName: "alice", Source: subjectSourcePeerCredentials,
	}), emergencystop.SurfaceHook, "claudecode", nil, nil, nil, "", "", false)
	if verified.UnverifiedUser {
		t.Fatalf("a verified subject must not be unverified: %+v", verified)
	}

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = dir
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	rt := NewEmergencyStopRuntime(store, nil, NewSidecarHealth(), func() *config.Config { return cfg }, nil)
	defer rt.Stop()
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.SetEmergencyStop(rt)
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-user", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny,
		Scope: emergencystop.Scope{Users: []emergencystop.UserSelector{{Name: "mallory"}}}, Reason: "user stop",
	})
	claudeConn, ok := sharedDefaultRegistry().Get("claudecode")
	if !ok {
		t.Fatal("claudecode connector missing from registry")
	}
	profile := claudeConn.(connector.HookProfileProvider).HookProfile(connector.SetupOpts{})
	hook := agentHookRequest{HookEventName: "PreToolUse", ToolName: "Bash"}
	if _, gated := api.emergencyStopHook(sandboxCtx, profile, "claudecode", hook, []byte(`{}`), map[string]interface{}{}, nil); !gated {
		t.Fatal("a user-scoped stop must fail closed on a request without a verified subject")
	}
	other := withVerifiedSubject(context.Background(), VerifiedSubject{
		IDKind: "posix_uid", UserID: "1042", UserName: "alice", Source: subjectSourcePeerCredentials,
	})
	if _, gated := api.emergencyStopHook(other, profile, "claudecode", hook, []byte(`{}`), map[string]interface{}{}, nil); gated {
		t.Fatal("a user-scoped stop must not hold another verified user")
	}
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-rel-user", Issuer: emergencystop.LocalAdminIssuer, Seq: 2,
		Action: emergencystop.ActionRelease, Scope: emergencystop.Scope{All: true},
	})
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-group", Issuer: emergencystop.LocalAdminIssuer, Seq: 3,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny,
		Scope: emergencystop.Scope{Groups: []string{"contractors"}}, Reason: "group stop",
	})
	if _, gated := api.emergencyStopHook(sandboxCtx, profile, "claudecode", hook, []byte(`{}`), map[string]interface{}{}, nil); !gated {
		t.Fatal("a group-scoped stop must fail closed on a request without a verified subject")
	}
}

// slowLoadStore delays the first LoadState after it has read the store, the
// window in which a second reload used to publish first.
type slowLoadStore struct {
	emergencystop.Store
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (s *slowLoadStore) LoadState() (*emergencystop.State, bool, error) {
	st, existed, err := s.Store.LoadState()
	s.once.Do(func() {
		close(s.entered)
		<-s.release
	})
	return st, existed, err
}

// Two concurrent reloads (fsnotify and an HTTP poke) never leave an older
// load published: the later reload's snapshot wins.
func TestEmergencyStopConcurrentReloadsNeverPublishAStaleSnapshot(t *testing.T) {
	dir := t.TempDir()
	inner := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	store := &slowLoadStore{Store: inner, entered: make(chan struct{}), release: make(chan struct{})}
	rt := NewEmergencyStopRuntime(store, nil, nil, nil, nil)
	defer rt.Stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); rt.Reload(context.Background(), "fsnotify") }()
	<-store.entered // the first reload read the empty store and waits

	if _, err := emergencystop.Apply(context.Background(), &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-race", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny, Scope: emergencystop.Scope{All: true}, Reason: "race",
	}, emergencystop.ApplyOptions{Store: inner}); err != nil {
		t.Fatal(err)
	}
	wg.Add(1)
	go func() { defer wg.Done(); rt.Reload(context.Background(), "poke") }()
	time.Sleep(50 * time.Millisecond) // let the second reload run (or wait for the first)
	close(store.release)
	wg.Wait()

	snap := rt.Snapshot()
	if snap == nil || snap.Invalid || snap.Epoch != 1 {
		t.Fatalf("after concurrent reloads the published snapshot = %+v, want the engaged epoch 1", snap)
	}
}

// historyCallStore records each ReadHistoryAfter argument.
type historyCallStore struct {
	emergencystop.Store
	mu    sync.Mutex
	after []uint64
}

func (s *historyCallStore) ReadHistoryAfter(after uint64) ([]emergencystop.HistoryEntry, error) {
	s.mu.Lock()
	s.after = append(s.after, after)
	s.mu.Unlock()
	return s.Store.ReadHistoryAfter(after)
}

func (s *historyCallStore) lastAfter() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.after) == 0 {
		return ^uint64(0)
	}
	return s.after[len(s.after)-1]
}

// The gateway imports an engage or release into audit.db at once (the
// history entry is written before the poke), persists its cursor, and a
// restarted gateway imports nothing again; a wiped store starts over.
func TestEmergencyStopHistoryImportIsLiveAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "gateway-data")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgFn := func() *config.Config { return cfg }
	inner := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(filepath.Join(dir, "es"))})

	first := NewEmergencyStopRuntime(inner, nil, nil, cfgFn, nil)
	engageTestStop(t, first, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-h1", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny, Scope: emergencystop.Scope{All: true}, Reason: "x",
	})
	if first.lastImportedEpoch != 1 {
		t.Fatalf("engage imported up to epoch %d, want 1 (live)", first.lastImportedEpoch)
	}
	engageTestStop(t, first, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-h2", Issuer: emergencystop.LocalAdminIssuer, Seq: 2,
		Action: emergencystop.ActionRelease, Scope: emergencystop.Scope{All: true},
	})
	if first.lastImportedEpoch != 2 {
		t.Fatalf("release imported up to epoch %d, want 2 (live)", first.lastImportedEpoch)
	}
	first.Stop()
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, emergencyStopHistoryCursorFile))
	if err != nil || strings.TrimSpace(string(raw)) != "2" {
		t.Fatalf("history cursor = %q %v, want 2", raw, err)
	}

	// Restart: the import starts after the cursor, so nothing is replayed.
	restartStore := &historyCallStore{Store: inner}
	second := NewEmergencyStopRuntime(restartStore, nil, nil, cfgFn, nil)
	second.Reload(context.Background(), "startup")
	second.Stop()
	if second.lastImportedEpoch != 2 || restartStore.lastAfter() != 2 {
		t.Fatalf("restart imported after epoch %d (cursor %d), want after 2", restartStore.lastAfter(), second.lastImportedEpoch)
	}

	// A wiped store starts over at epoch 1: the stale cursor is dropped.
	if err := os.RemoveAll(filepath.Join(dir, "es")); err != nil {
		t.Fatal(err)
	}
	fresh := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(filepath.Join(dir, "es"))})
	if _, err := emergencystop.Apply(context.Background(), &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-new", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny, Scope: emergencystop.Scope{All: true}, Reason: "y",
	}, emergencystop.ApplyOptions{Store: fresh}); err != nil {
		t.Fatal(err)
	}
	wipedStore := &historyCallStore{Store: fresh}
	third := NewEmergencyStopRuntime(wipedStore, nil, nil, cfgFn, nil)
	third.Reload(context.Background(), "startup")
	third.Stop()
	if wipedStore.lastAfter() != 0 || third.lastImportedEpoch != 1 {
		t.Fatalf("wiped store: imported after %d up to %d, want after 0 up to 1", wipedStore.lastAfter(), third.lastImportedEpoch)
	}
}

// The layer states the gateway reports: one-hot per layer, idle while
// disengaged, active while engaged, the outage latch degraded while it lags
// state.json, and disabled where the configuration turned a layer off.
func TestEmergencyStopLayerStates(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cfg := config.DefaultConfig()
	states := func(snap *emergencystop.Snapshot, status emergencystop.LoadStatus) map[string]string {
		t.Helper()
		got := map[string]string{}
		sums := map[string]int64{}
		for _, p := range emergencyStopLayerStates(cfg, snap, status, now) {
			valid := false
			for _, st := range emergencyStopLayerStateValues {
				valid = valid || st == p.state
			}
			if !valid || (p.value != 0 && p.value != 1) {
				t.Fatalf("bad point %+v", p)
			}
			sums[p.layer] += p.value
			if p.value == 1 {
				got[p.layer] = p.state
			}
		}
		for _, layer := range []string{emergencystop.LayerHook, emergencystop.LayerProxy, emergencystop.LayerACP,
			emergencystop.LayerInspect, emergencystop.LayerEvaluate, emergencystop.LayerHookOutage, emergencystop.LayerSandbox} {
			if sums[layer] != 1 {
				t.Fatalf("layer %s has %d current states, want 1", layer, sums[layer])
			}
		}
		return got
	}
	if got := states(nil, emergencystop.LoadStatus{}); got[emergencystop.LayerHook] != "idle" || got[emergencystop.LayerSandbox] != "idle" {
		t.Fatalf("disengaged: %v", got)
	}
	st := emergencystop.NewEmptyState()
	st.Epoch = 2
	st.ActiveDirectives = []emergencystop.ActiveDirective{{Directive: emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-l", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny, Scope: emergencystop.Scope{All: true},
		Surfaces: []string{emergencystop.SurfaceAll}, Reason: "x",
	}}}
	snap := emergencystop.CompileSnapshot(st)
	got := states(snap, emergencystop.LoadStatus{StateEpoch: 2})
	if got[emergencystop.LayerProxy] != "active" || got[emergencystop.LayerHookOutage] != "active" {
		t.Fatalf("engaged: %v", got)
	}
	if got := states(snap, emergencystop.LoadStatus{StateEpoch: 2, NeedsLatchRepair: true}); got[emergencystop.LayerHookOutage] != "degraded" {
		t.Fatalf("engaged with a lagging latch: %v", got)
	}
	cfg.EmergencyStop.Layers.Sandbox = config.EmergencyStopLayerOff
	cfg.EmergencyStop.Layers.Egress = config.EmergencyStopLayerOff
	got = states(snap, emergencystop.LoadStatus{StateEpoch: 2})
	if got[emergencystop.LayerSandbox] != "disabled" || got[emergencystop.LayerEgress] != "disabled" {
		t.Fatalf("layers off: %v", got)
	}
}

// layerStateRecorder is a v8 runtime that records the metric families
// emitted and runs each builder.
type layerStateRecorder struct {
	mu       sync.Mutex
	families []observability.EventName
}

func (r *layerStateRecorder) Emit(context.Context, router.Metadata, observabilityruntime.EmitBuilder) (pipeline.LocalLogOutcome, error) {
	return pipeline.LocalLogOutcome{}, nil
}

func (r *layerStateRecorder) RecordGeneratedMetric(_ context.Context, family observability.EventName, _ observabilityruntime.GeneratedMetricBuilder) (telemetry.V8MetricRecordResult, error) {
	r.mu.Lock()
	r.families = append(r.families, family)
	r.mu.Unlock()
	return telemetry.V8MetricRecordResult{}, nil
}

func (r *layerStateRecorder) count(family string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, f := range r.families {
		if string(f) == family {
			n++
		}
	}
	return n
}

// Every reload records defenseclaw.emergency_stop.layer.state, so the
// layer-degraded alert and the layer panel receive live values.
func TestEmergencyStopReloadEmitsLayerStateMetric(t *testing.T) {
	dir := t.TempDir()
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	rec := &layerStateRecorder{}
	cfg := config.DefaultConfig()
	rt := NewEmergencyStopRuntime(store, nil, nil, func() *config.Config { return cfg }, func() sidecarRuntimeEmitter { return rec })
	defer rt.Stop()
	rt.Reload(context.Background(), "startup")
	if n := rec.count(observability.TelemetryInstrumentDefenseClawEmergencyStopLayerState); n == 0 {
		t.Fatal("a reload recorded no layer state")
	}
}

// A GET or HEAD the fetch interceptor redirects is refused while a stop
// holds, never forwarded upstream; disengaged, the gate passes it on.
func TestEmergencyStopGatesReadOnlyPassthrough(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = dir
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	health := NewSidecarHealth()
	rt := NewEmergencyStopRuntime(store, nil, health, func() *config.Config { return cfg }, nil)
	defer rt.Stop()
	proxy := &GuardrailProxy{cfg: &cfg.Guardrail, health: health, skipAuthForTest: true}
	proxy.SetEmergencyStop(rt)

	get := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		req.Header.Set("X-DC-Target-URL", "https://api.openai.com")
		return req
	}
	if proxy.emergencyStopReadOnlyProxy(httptest.NewRecorder(), get()) {
		t.Fatal("disengaged: the read-only gate must pass the call on")
	}
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-ro", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeDeny, Scope: emergencystop.Scope{All: true}, Reason: "INC-77",
	})
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := get()
		req.Method = method
		rec := httptest.NewRecorder()
		proxy.handleReadOnlyPassthrough(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("X-DefenseClaw-Blocked") != "true" {
			t.Fatalf("%s under Emergency Stop = %d %v, want 403 X-DefenseClaw-Blocked", method, rec.Code, rec.Header())
		}
		if method == http.MethodGet && !strings.Contains(rec.Body.String(), "INC-77") {
			t.Fatalf("GET refusal does not name the stop: %q", rec.Body.String())
		}
	}
}

// The guardian's enforcement report endpoint refuses on Secure Client, as
// the other Emergency Stop handlers do.
func TestManagedEmergencyStopEnforcementRefusesSecureClient(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DeploymentMode = "managed_enterprise"
	cfg.Enterprise.Profile = managed.ProfileSecureClient
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	if !api.managedAIDOnly() {
		t.Fatal("the Secure Client config does not select the managed AID-only posture")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, managedEmergencyStopEnforcementPath, strings.NewReader(`{"layer":"process","count":1}`))
	req.RemoteAddr = "127.0.0.1:12345"
	api.handleManagedEmergencyStopEnforcement(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not_supported_secure_client") {
		t.Fatalf("Secure Client enforcement report = %d %q, want 403 not_supported_secure_client", rec.Code, rec.Body.String())
	}
}
