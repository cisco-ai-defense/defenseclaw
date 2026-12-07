//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func stoppedFromPreparedCreate(t *testing.T, cfg *config.Config, req sandboxapi.CreateRequest) (*Runtime, *record, recordStore) {
	t.Helper()
	store := testRecordStore(t)
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(r)
	stopBeforeScope := errors.New("fixture stops before scope")
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		return compile.Rendered{}, stopBeforeScope
	}
	if _, err := r.Create(context.Background(), req); !errors.Is(err, stopBeforeScope) {
		t.Fatalf("fixture creation did not reach the durable prepared record: %v", err)
	}
	rec := r.records[req.Name]
	if rec == nil || rec.Phase != "creating" || rec.ScopeNonce != "" || rec.ScopeInvocation != "" {
		t.Fatal("fixture did not stop before scope entry")
	}
	rec.Phase = "stopped"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	return r, rec, store
}

func freshStartCredential() *sandboxapi.LLMCredential {
	return &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}
}

func TestBoxStartRestrictedUserNSRefusesBeforeRestartIntent(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	r.appArmorRead = func(string) ([]byte, error) { return []byte("1\n"), nil }
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		t.Fatal("restricted host reached the Box restart renderer")
		return compile.Rendered{}, nil
	}
	if _, err := r.Start(t.Context(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || !strings.Contains(err.Error(), "restricted user namespaces") ||
		store.loadAll().records[0].Phase != "stopped" {
		t.Fatalf("restricted host saved a Box restart intent: %v", err)
	}
}

func TestBoxStartRefusesBeforeRestartIntentWithoutIngress(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	r.ingressReady = func() bool { return false }
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		t.Fatal("Box rendered a restart without ingress")
		return compile.Rendered{}, nil
	}
	if _, err := r.Start(t.Context(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || store.loadAll().records[0].Phase != "stopped" {
		t.Fatalf("unavailable ingress changed a stopped record: %v", err)
	}
}

type nonceReaderFunc func([]byte) (int, error)

func (f nonceReaderFunc) Read(p []byte) (int, error) { return f(p) }

type cancelOnReadyRecord struct {
	context.Context
	store recordStore
}

func (c cancelOnReadyRecord) Err() error {
	loaded := c.store.loadAll()
	if !loaded.unavailable && len(loaded.records) == 1 && loaded.records[0].Phase == "ready" {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestBoxStartPreservesCreationSafetyFlags(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(),
		NoMCP: true, LLM: freshStartCredential()}
	r, rec, _ := stoppedFromPreparedCreate(t, cfg, req)
	called := false
	stopAfterCheck := errors.New("fixture stops after checking the admitted request")
	r.renderLaunch = func(_ context.Context, _ *config.Config, got sandboxapi.CreateRequest, _ createAdmission,
		_ boxLayout) (compile.Rendered, error) {
		called = true
		if !got.NoMCP {
			t.Errorf("Start discarded the no-MCP creation flag")
		}
		return compile.Rendered{}, stopAfterCheck
	}
	_, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()})
	if !called || !errors.Is(err, stopAfterCheck) {
		t.Fatalf("Start did not rerender with the saved request: called=%t err=%v", called, err)
	}
}

func TestBoxStartRefusesChangedRepositoryPolicyBeforeChangingRecord(t *testing.T) {
	cfg := config.DefaultConfig()
	project := t.TempDir()
	policy := filepath.Join(project, ".defenseclaw", "sandbox.yaml")
	if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, []byte("version: 1\negress: {block: [example.invalid]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: project, LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	_, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()})
	if !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || !strings.Contains(err.Error(), "--accept-policy-change none") ||
		!strings.Contains(err.Error(), rec.RepoPolicyDigest) {
		t.Fatalf("changed repository policy did not refuse restart before side effects: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" {
		t.Fatalf("changed policy modified the stopped record: %+v errors=%v", loaded, loaded.errs)
	}
}

func TestBoxAcceptedPolicyMustStillMatchAndValidate(t *testing.T) {
	for _, tc := range []struct {
		name, content, accepted string
		code                    string
	}{
		{"changed after review", "version: 1\negress: {block: [other.invalid]}\n", sandboxapi.NoRepoPolicy, sandboxapi.CodeConflict},
		{"invalid policy", "version: [not a mapping]\n", sandboxapi.NoRepoPolicy, sandboxapi.CodePackInvalid},
		{"invalid digest", "version: 1\negress: {block: [other.invalid]}\n", "untrusted", sandboxapi.CodeInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			project := t.TempDir()
			policy := filepath.Join(project, ".defenseclaw", "sandbox.yaml")
			if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(policy, []byte("version: 1\negress: {block: [example.invalid]}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: project, LLM: freshStartCredential()}
			r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
			if err := os.WriteFile(policy, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential(), AcceptPolicyDigest: tc.accepted})
			if !sandboxapi.IsCode(err, tc.code) {
				t.Fatalf("invalid accepted policy was admitted: %v", err)
			}
			loaded := store.loadAll()
			if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
				loaded.records[0].RepoPolicyDigest != rec.RepoPolicyDigest || loaded.records[0].PendingPolicyDigest != "" {
				t.Fatalf("refused policy changed the stopped record: records=%+v errors=%v", loaded.records, loaded.errs)
			}
		})
	}
}

func TestBoxStartExplicitlyAcceptsChangedRepositoryPolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	project := t.TempDir()
	policy := filepath.Join(project, ".defenseclaw", "sandbox.yaml")
	if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, []byte("version: 1\negress: {block: [example.invalid]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: project, LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	oldDigest := rec.RepoPolicyDigest
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	stoppedByRenderer := errors.New("fixture stops after admitted policy")
	called := false
	r.renderLaunch = func(_ context.Context, _ *config.Config, got sandboxapi.CreateRequest, admitted createAdmission,
		_ boxLayout) (compile.Rendered, error) {
		called = true
		loaded := store.loadAll()
		if got.RepoPolicyDigest != sandboxapi.NoRepoPolicy || admitted.repoDigest != sandboxapi.NoRepoPolicy ||
			loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "creating" ||
			loaded.records[0].RepoPolicyDigest != oldDigest || loaded.records[0].PendingPolicyDigest != sandboxapi.NoRepoPolicy {
			t.Fatalf("accepted policy was not saved with the restart intent: request=%q admitted=%q records=%+v errors=%v",
				got.RepoPolicyDigest, admitted.repoDigest, loaded.records, loaded.errs)
		}
		return compile.Rendered{}, stoppedByRenderer
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{
		LLM: freshStartCredential(), AcceptPolicyDigest: sandboxapi.NoRepoPolicy,
	}); !errors.Is(err, stoppedByRenderer) || !called {
		t.Fatalf("explicit policy acceptance did not reach the renderer: called=%t err=%v", called, err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].RepoPolicyDigest != oldDigest || loaded.records[0].PendingPolicyDigest != "" {
		t.Fatalf("failed accepted restart did not restore prior policy: records=%+v errors=%v", loaded.records, loaded.errs)
	}
}

func TestBoxAcceptedRepositoryPolicyPersistsAfterSuccessfulRestart(t *testing.T) {
	for _, tc := range []struct {
		name, replacement string
		remove            bool
	}{
		{"removed", "", true},
		{"changed", "version: 1\negress: {block: [other.invalid]}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			project := t.TempDir()
			policy := filepath.Join(project, ".defenseclaw", "sandbox.yaml")
			if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(policy, []byte("version: 1\negress: {block: [example.invalid]}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: project, LLM: freshStartCredential()}
			r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
			prepareRestartScopeFixture(t, r, store)
			var changeErr error
			if tc.remove {
				changeErr = os.Remove(policy)
			} else {
				changeErr = os.WriteFile(policy, []byte(tc.replacement), 0o600)
			}
			if changeErr != nil {
				t.Fatal(changeErr)
			}
			accepted := sandboxapi.NoRepoPolicy
			if !tc.remove {
				current, err := packs.LoadRepoPolicy(project)
				if err != nil || current == nil {
					t.Fatalf("load changed policy: %v", err)
				}
				accepted = current.Digest
				if accepted == rec.RepoPolicyDigest || !sandboxapi.ValidRepoPolicyDigest(accepted) {
					t.Fatalf("replacement has no new valid digest: %q", accepted)
				}
			}
			done := make(chan error, 1)
			r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
				return "0123456789abcdef0123456789abcdef", done, nil
			}
			view, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{
				LLM: freshStartCredential(), AcceptPolicyDigest: accepted,
			})
			loaded := store.loadAll()
			if err != nil || view == nil || view.Phase != "ready" || loaded.unavailable || len(loaded.records) != 1 ||
				loaded.records[0].Phase != "ready" || loaded.records[0].Restarting ||
				loaded.records[0].RepoPolicyDigest != accepted || loaded.records[0].PendingPolicyDigest != "" {
				t.Fatalf("accepted policy was not committed on success: view=%+v err=%v records=%+v loadErrors=%v",
					view, err, loaded.records, loaded.errs)
			}
			if _, err := r.Stop(context.Background(), rec.Name); err != nil {
				t.Fatal(err)
			}
			done <- nil
			close(done)
		})
	}
}

func TestBoxInterruptedAcceptedPolicyRestartKeepsPriorDigest(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	rec.RepoPolicyDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	reserved, err := r.reserveRestartRecord(rec, sandboxapi.NoRepoPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if reserved.RepoPolicyDigest != rec.RepoPolicyDigest || reserved.PendingPolicyDigest != sandboxapi.NoRepoPolicy {
		t.Fatalf("restart intent did not preserve old and pending policy digests: %+v", reserved)
	}
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	view, err := reloaded.Get(context.Background(), rec.Name)
	loaded := store.loadAll()
	if err != nil || view == nil || view.Phase != "stopped" || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].RepoPolicyDigest != rec.RepoPolicyDigest || loaded.records[0].PendingPolicyDigest != "" ||
		loaded.records[0].Restarting {
		t.Fatalf("crashed accepted restart changed prior policy: view=%+v err=%v records=%+v errors=%v", view, err, loaded.records, loaded.errs)
	}
}

func TestBoxFailedRestartRestoresStoppedRecordWithoutDeletingLayout(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	stoppedByRenderer := errors.New("fixture renderer unavailable")
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		return compile.Rendered{}, stoppedByRenderer
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !errors.Is(err, stoppedByRenderer) {
		t.Fatalf("unexpected restart result: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].ID != rec.ID {
		t.Fatalf("failed restart did not restore the durable stopped identity: %+v errors=%v", loaded, loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("failed restart removed the prior agent home: %v", err)
	}
}

func TestBoxStartRefusesDamagedLayoutAndKeepsStoppedIdentity(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	private := filepath.Join(r.boxRoot, rec.ID, "private")
	if err := os.Chmod(private, 0o755); err != nil {
		t.Fatal(err)
	}
	called := false
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		called = true
		return compile.Rendered{}, nil
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || called {
		t.Fatalf("damaged private layout reached renderer: called=%t err=%v", called, err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		r.Holds(rec.Name) != backend.Held {
		t.Fatalf("damaged layout lost the stopped name: errors=%v", loaded.errs)
	}
}

func TestBoxStopAndDeleteRefuseActiveRestart(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	stopAfterCheck := errors.New("fixture stops after lifecycle checks")
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		if _, err := r.Stop(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
			t.Errorf("Stop raced an active restart: %v", err)
		}
		if _, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
			t.Errorf("Delete raced an active restart: %v", err)
		}
		return compile.Rendered{}, stopAfterCheck
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !errors.Is(err, stopAfterCheck) {
		t.Fatalf("active restart ended unexpectedly: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" {
		t.Fatalf("active restart did not restore the stopped record: errors=%v", loaded.errs)
	}
}

func TestBoxStartRevokesStaleHelperBeforeRendering(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, _ := stoppedFromPreparedCreate(t, cfg, req)
	stale := r.helperCredentialPath(rec.ID)
	if err := os.WriteFile(stale, []byte("stale fixture capability"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopAfterCheck := errors.New("fixture stops after stale capability check")
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale helper capability remained at render time: %v", err)
		}
		return compile.Rendered{}, stopAfterCheck
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !errors.Is(err, stopAfterCheck) {
		t.Fatalf("unexpected restart result: %v", err)
	}
}

func TestBoxRestartIntentRecoversStoppedAfterDaemonCrash(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	if _, err := r.reserveRestartRecord(rec, rec.RepoPolicyDigest); err != nil {
		t.Fatal(err)
	}
	stale := r.helperCredentialPath(rec.ID)
	if err := os.WriteFile(stale, []byte("stale fixture capability"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	view, err := reloaded.Get(context.Background(), rec.Name)
	if err != nil || view.Phase != "stopped" || view.ID != rec.ID {
		t.Fatalf("crash recovery stranded a restart intent: view=%+v err=%v", view, err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("crash recovery retained a stale helper capability: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(reloaded.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("crash recovery removed the prior home: %v", err)
	}
}

func TestBoxRestartCrashWithAmbiguousScopeKeepsQuarantine(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	reserved, err := r.reserveRestartRecord(rec, rec.RepoPolicyDigest)
	if err != nil {
		t.Fatal(err)
	}
	reserved.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(reserved); err != nil {
		t.Fatal(err)
	}
	stopped := false
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		scopeStopper: func(context.Context, string, string, string) error { stopped = true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if !stopped || !reloaded.unavailable || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "creating" || !loaded.records[0].Restarting ||
		loaded.records[0].ScopeNonce != reserved.ScopeNonce {
		t.Fatalf("ambiguous crash was restored: stopped=%t unavailable=%t records=%+v errors=%v",
			stopped, reloaded.unavailable, loaded.records, loaded.errs)
	}
}

func TestBoxRestartCrashStopsScopeBeforeRestoringIdentity(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	priorDigest := "sha256:" + strings.Repeat("a", 64)
	rec.RepoPolicyDigest = priorDigest
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	reserved, err := r.reserveRestartRecord(rec, sandboxapi.NoRepoPolicy)
	if err != nil {
		t.Fatal(err)
	}
	reserved.ScopeNonce = "fedcba9876543210fedcba9876543210"
	reserved.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(reserved); err != nil {
		t.Fatal(err)
	}
	stopped := false
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
			loaded := store.loadAll()
			if id != rec.ID || nonce != reserved.ScopeNonce || invocation != reserved.ScopeInvocation ||
				loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "creating" {
				t.Fatalf("restart identity changed before scope stop: records=%+v errors=%v", loaded.records, loaded.errs)
			}
			stopped = true
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if !stopped || reloaded.unavailable || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "stopped" || loaded.records[0].Restarting ||
		loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" ||
		loaded.records[0].RepoPolicyDigest != priorDigest || loaded.records[0].PendingPolicyDigest != "" {
		t.Fatalf("scope crash did not restore stopped identity: stopped=%t records=%+v errors=%v",
			stopped, loaded.records, loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(reloaded.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("crash recovery removed the prior home: %v", err)
	}
}

func TestBoxRestartProvenStoppedAbortRecoversPriorIdentity(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	prepareRestartScopeFixture(t, r, store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
		cancel()
		return "0123456789abcdef0123456789abcdef", make(chan error), nil
	}
	if _, err := r.Start(ctx, rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); err == nil {
		t.Fatal("cancelled scope entry returned a ready sandbox")
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" || loaded.records[0].ID != rec.ID {
		t.Fatalf("proven-stopped abort stranded the Box: records=%+v errors=%v", loaded.records, loaded.errs)
	}
	if _, err := os.Lstat(r.helperCredentialPath(rec.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proven-stopped abort retained its helper capability: %v", err)
	}
}

func TestBoxRestartAbortRecoversPublishedErrorSave(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	prepareRestartScopeFixture(t, r, store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
		cancel()
		return "0123456789abcdef0123456789abcdef", make(chan error), nil
	}
	failedAfterWrite := false
	r.store.afterSave = func(saved *record) error {
		if !failedAfterWrite && saved.Phase == "error" && saved.Restarting {
			failedAfterWrite = true
			return errors.New("fixture abort save reported failure after publication")
		}
		return nil
	}
	if _, err := r.Start(ctx, rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); err == nil || !failedAfterWrite {
		t.Fatalf("abort save fault did not fail closed: failed=%t err=%v", failedAfterWrite, err)
	}
	if got := r.RefreshHold(rec.Name); got != backend.Held {
		t.Fatalf("published abort did not recover a held stopped Box: %v", got)
	}
	view, err := r.Get(context.Background(), rec.Name)
	loaded := store.loadAll()
	if err != nil || view == nil || view.Phase != "stopped" || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "stopped" || loaded.records[0].Restarting || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("published abort was not restored: view=%+v err=%v records=%+v loadErrors=%v", view, err, loaded.records, loaded.errs)
	}
}

func prepareRestartScopeFixture(t *testing.T, r *Runtime, store recordStore) {
	t.Helper()
	r.auditSecret = func(context.Context, string, string, string) error { return nil }
	r.scopeStopper = func(context.Context, string, string, string) error { return nil }
	r.boxPinVerifier = func(string, string, string, string) error { return nil }
	binDir := filepath.Join(store.dataDir, "sandbox", "box-bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("test-only binary"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		return compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true;\n"}, nil
	}
}

func TestBoxRestartAmbiguousScopeNeverRestoresStopped(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	prepareRestartScopeFixture(t, r, store)
	r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
		return "", nil, errors.New("fixture scope identity is unavailable")
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); err == nil {
		t.Fatal("ambiguous launch returned a ready sandbox")
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "uncertain" ||
		!validScopeInvocation(loaded.records[0].ScopeNonce) || loaded.records[0].ScopeInvocation != "" ||
		r.Holds(rec.Name) != backend.Unavailable {
		t.Fatalf("ambiguous scope lost its conservative hold: errors=%v", loaded.errs)
	}
}

func TestBoxRestartPolicyOptionsSurviveRecordReload(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(),
		NoMCP: true, LLM: freshStartCredential()}
	_, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(reloaded)
	called := false
	stopAfterCheck := errors.New("fixture stopped after persisted policy check")
	reloaded.renderLaunch = func(_ context.Context, _ *config.Config, got sandboxapi.CreateRequest, admitted createAdmission,
		_ boxLayout) (compile.Rendered, error) {
		called = true
		if !got.NoMCP || admitted.repoDigest != sandboxapi.NoRepoPolicy {
			t.Errorf("persisted restart policy changed: no_mcp=%t digest=%q", got.NoMCP, admitted.repoDigest)
		}
		return compile.Rendered{}, stopAfterCheck
	}
	if _, err := reloaded.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !called || !errors.Is(err, stopAfterCheck) {
		t.Fatalf("reloaded policy did not reach the renderer: called=%t err=%v", called, err)
	}
}

func TestBoxShutdownDuringRestartRecoversStoppedIdentityOnReload(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	entered := make(chan struct{})
	release := make(chan struct{})
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		close(entered)
		<-release
		return compile.Rendered{}, errors.New("fixture render was interrupted")
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- r.Run(runCtx) }()
	startDone := make(chan error, 1)
	go func() {
		_, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()})
		startDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("restart never reached renderer")
	}
	cancelRun()
	select {
	case <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waited on a pre-scope restart")
	}
	close(release)
	select {
	case err := <-startDone:
		if err == nil {
			t.Fatal("restart succeeded after shutdown")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("restart did not finish after shutdown")
	}
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	view, err := reloaded.Get(context.Background(), rec.Name)
	phase := ""
	if view != nil {
		phase = view.Phase
	}
	if err != nil || view == nil || phase != "stopped" || view.ID != rec.ID {
		t.Fatalf("shutdown stranded a restart: phase=%q err=%v", phase, err)
	}
	if info, err := os.Lstat(filepath.Join(reloaded.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("shutdown removed the prior home: %v", err)
	}
}

func TestBoxSuccessfulRestartClearsRecoveryMarker(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	prepareRestartScopeFixture(t, r, store)
	done := make(chan error, 1)
	r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
		return "0123456789abcdef0123456789abcdef", done, nil
	}
	view, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()})
	if err != nil || view == nil || view.Phase != "ready" {
		t.Fatalf("restart did not become ready: view=%+v err=%v", view, err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Restarting || loaded.records[0].Phase != "ready" {
		t.Fatalf("successful restart retained a recovery marker: records=%+v errors=%v", loaded.records, loaded.errs)
	}
	if _, err := r.Stop(context.Background(), rec.Name); err != nil {
		t.Fatal(err)
	}
	done <- nil
	close(done)
}

func TestBoxRefreshHoldDoesNotRecoverAnActiveRestart(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	if _, err := r.reserveRestartRecord(rec, rec.RepoPolicyDigest); err != nil {
		t.Fatal(err)
	}
	capability := r.helperCredentialPath(rec.ID)
	if err := os.WriteFile(capability, []byte("fixture capability"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.unavailable = true
	r.mu.Unlock()
	if hold := r.RefreshHold(rec.Name); hold != backend.Unavailable {
		t.Fatalf("active restart was made available by reload: %v", hold)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "creating" || !loaded.records[0].Restarting {
		t.Fatalf("active restart was rewritten by reload: records=%+v errors=%v", loaded.records, loaded.errs)
	}
	if _, err := os.Lstat(capability); err != nil {
		t.Fatalf("active restart capability was revoked: %v", err)
	}
}

func TestBoxRefreshHoldPublishesARecoveredStoppedRestart(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	interrupted := errors.New("fixture makes the runtime unavailable before scope entry")
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return compile.Rendered{}, interrupted
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !errors.Is(err, interrupted) {
		t.Fatalf("restart did not fail before scope entry: %v", err)
	}
	if hold := r.RefreshHold(rec.Name); hold != backend.Held {
		t.Fatalf("recovered Box name is not held: %v", hold)
	}
	loaded := store.loadAll()
	view, err := r.Get(context.Background(), rec.Name)
	phase := ""
	if view != nil {
		phase = view.Phase
	}
	if err != nil || view == nil || phase != "stopped" || view.ID != rec.ID ||
		loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" || loaded.records[0].Restarting {
		t.Fatalf("recovered memory and disk differ: phase=%q err=%v recordCount=%d loadErrors=%v",
			phase, err, len(loaded.records), loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("recovery removed the prior home: %v", err)
	}
}

func TestBoxCancelledBeforeScopeStarterClearsUnlaunchedNonce(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	reserved, err := r.reserveRestartRecord(rec, rec.RepoPolicyDigest)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.randomSource = nonceReaderFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 0x42
		}
		cancel()
		return len(p), nil
	})
	failedAfterWrite := false
	r.store.afterSave = func(saved *record) error {
		if !failedAfterWrite && saved.Phase == "creating" && saved.ScopeNonce == "" {
			failedAfterWrite = true
			return errors.New("fixture restart clear reported failure after publication")
		}
		return nil
	}
	called := false
	err = r.beginScopeLaunch(ctx, reserved, func(context.Context, string, string) (string, error) {
		called = true
		return "0123456789abcdef0123456789abcdef", nil
	})
	if err == nil || called || !failedAfterWrite {
		t.Fatalf("cancelled launch reached scope starter or missed the save fault: called=%t failed=%t err=%v", called, failedAfterWrite, err)
	}
	if err := r.restoreFailedRestart(rec); err != nil {
		t.Fatalf("cleared unlaunched restart did not restore stopped state: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" || loaded.records[0].ScopeNonce != "" ||
		loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("unlaunched cancellation retained an ambiguous scope: records=%+v errors=%v", loaded.records, loaded.errs)
	}
	if got := r.Holds(rec.Name); got != backend.Held {
		t.Fatalf("restored restart is not held in memory: %v", got)
	}
	if view, err := r.Get(context.Background(), rec.Name); err != nil || view == nil || view.Phase != "stopped" {
		t.Fatalf("restored restart is not stopped in memory: view=%+v err=%v", view, err)
	}
}

func TestBoxFreshCreateCancellationBeforeStarterCanBeDiscarded(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000039")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.randomSource = nonceReaderFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 0x42
		}
		cancel()
		return len(p), nil
	})
	called := false
	err = r.beginScopeLaunch(ctx, reserved, func(context.Context, string, string) (string, error) {
		called = true
		return "0123456789abcdef0123456789abcdef", nil
	})
	if err == nil || called {
		t.Fatalf("cancelled create reached scope starter: called=%t err=%v", called, err)
	}
	if err := r.discardUnstarted(rec.Name); err != nil || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("unlaunched create could not be discarded: err=%v hold=%v", err, r.Holds(rec.Name))
	}
}

func TestBoxUnlaunchedClearRetriesPostPublicationSaveError(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000042")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.randomSource = nonceReaderFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 0x42
		}
		cancel()
		return len(p), nil
	})
	failedAfterWrite := false
	r.store.afterSave = func(saved *record) error {
		if !failedAfterWrite && saved.Phase == "creating" && saved.ScopeNonce == "" {
			failedAfterWrite = true
			return errors.New("fixture clear reported failure after publication")
		}
		return nil
	}
	called := false
	err = r.beginScopeLaunch(ctx, reserved, func(context.Context, string, string) (string, error) {
		called = true
		return "0123456789abcdef0123456789abcdef", nil
	})
	if err == nil || called || !failedAfterWrite {
		t.Fatalf("unlaunched clear did not exercise the failed save: called=%t failed=%t err=%v", called, failedAfterWrite, err)
	}
	if err := r.discardUnstarted(rec.Name); err != nil || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("retried clear did not release the unlaunched name: err=%v hold=%v", err, r.Holds(rec.Name))
	}
}

func TestBoxUnlaunchedClearFailsClosedAfterTwoSaveErrors(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000044")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.randomSource = nonceReaderFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 0x42
		}
		cancel()
		return len(p), nil
	})
	failures := 0
	r.store.afterSave = func(saved *record) error {
		if saved.Phase == "creating" && saved.ScopeNonce == "" {
			failures++
			return errors.New("fixture clear save reported failure")
		}
		return nil
	}
	called := false
	err = r.beginScopeLaunch(ctx, reserved, func(context.Context, string, string) (string, error) {
		called = true
		return "0123456789abcdef0123456789abcdef", nil
	})
	if err == nil || called || failures != 2 || !r.uncertainLaunch ||
		r.Holds(rec.Name) != backend.Unavailable || r.RefreshHold("another") != backend.Unavailable {
		t.Fatalf("two failed clear saves did not quarantine the launch: called=%t failures=%d uncertain=%t err=%v",
			called, failures, r.uncertainLaunch, err)
	}
}

func TestBoxRecoveredReadyScopeCanRestartAfterProvenStop(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stopped := false
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }, IngressReady: func() bool { return true },
		scopeStopper: func(context.Context, string, string, string) error { stopped = true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(reloaded)
	loaded := store.loadAll()
	if !stopped || reloaded.unavailable || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "stopped" || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("proven stopped ready Box cannot restart: stopped=%t records=%+v errors=%v",
			stopped, loaded.records, loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("recovery removed the prior home: %v", err)
	}
	stoppedByRenderer := errors.New("fixture reached the restarted renderer")
	reloaded.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		return compile.Rendered{}, stoppedByRenderer
	}
	if _, err := reloaded.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); !errors.Is(err, stoppedByRenderer) {
		t.Fatalf("recovered Box could not enter Start again: %v", err)
	}
}

func TestBoxRestartCrashBetweenReadySavesRestoresStopped(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	rec.Phase = "ready"
	rec.Restarting = true
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stopped := false
	reloaded, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		scopeStopper: func(context.Context, string, string, string) error { stopped = true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if !stopped || loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].Restarting || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("interrupted ready restart was not reconciled: stopped=%t records=%+v errors=%v",
			stopped, loaded.records, loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("interrupted ready recovery removed the prior home: %v", err)
	}
	view, err := reloaded.Get(context.Background(), rec.Name)
	if err != nil || view == nil || view.Phase != "stopped" {
		t.Fatalf("interrupted ready recovery did not publish the stopped view: view=%+v err=%v", view, err)
	}
}

func TestBoxRestartCancellationAfterReadySaveRestoresStopped(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	prepareRestartScopeFixture(t, r, store)
	stopped := false
	r.scopeStopper = func(context.Context, string, string, string) error { stopped = true; return nil }
	r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
		return "0123456789abcdef0123456789abcdef", make(chan error), nil
	}
	ctx := cancelOnReadyRecord{Context: context.Background(), store: store}
	_, err := r.Start(ctx, rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()})
	if err == nil || !stopped {
		t.Fatalf("ready-save cancellation did not stop the scope: stopped=%t err=%v", stopped, err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" || loaded.records[0].Restarting {
		t.Fatalf("ready-save cancellation lost the stopped identity: records=%+v errors=%v", loaded.records, loaded.errs)
	}
}

func TestBoxRestartReadyWriteFailuresRestoreStopped(t *testing.T) {
	for _, tc := range []struct {
		name       string
		completing bool
	}{
		{"first ready save", false},
		{"completed ready save", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
			r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
			prepareRestartScopeFixture(t, r, store)
			stops := 0
			r.scopeStopper = func(context.Context, string, string, string) error {
				stops++
				return nil
			}
			r.scopeStarter = func(context.Context, string, string, []string) (string, <-chan error, error) {
				return "0123456789abcdef0123456789abcdef", make(chan error), nil
			}
			armed := false
			r.store.afterSave = func(saved *record) error {
				if !armed && saved.Phase == "ready" && saved.Restarting != tc.completing {
					armed = true
					return errors.New("fixture ready save reported failure after publication")
				}
				return nil
			}
			if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{LLM: freshStartCredential()}); err == nil {
				t.Fatal("failed ready write returned a ready Box")
			}
			loaded := store.loadAll()
			view, viewErr := r.Get(context.Background(), rec.Name)
			if !armed || stops != 1 || loaded.unavailable || len(loaded.records) != 1 ||
				loaded.records[0].Phase != "stopped" || loaded.records[0].Restarting ||
				loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" ||
				viewErr != nil || view == nil || view.Phase != "stopped" {
				t.Fatalf("failed ready write lost stopped identity: armed=%t stops=%d records=%+v errors=%v view=%+v viewErr=%v",
					armed, stops, loaded.records, loaded.errs, view, viewErr)
			}
			if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
				t.Fatalf("failed ready write removed the prior home: %v", err)
			}
		})
	}
}
