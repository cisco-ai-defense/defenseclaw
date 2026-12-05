//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func stoppedFromPreparedCreate(t *testing.T, cfg *config.Config, req sandboxapi.CreateRequest) (*Runtime, *record, recordStore) {
	t.Helper()
	store := testRecordStore(t)
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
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
	if !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("changed repository policy did not refuse restart before side effects: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" {
		t.Fatalf("changed policy modified the stopped record: %+v errors=%v", loaded, loaded.errs)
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
