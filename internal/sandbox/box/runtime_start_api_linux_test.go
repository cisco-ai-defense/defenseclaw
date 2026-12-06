//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxStartReusesStoppedIdentityAndSavesNonceBeforeScope(t *testing.T) {
	store := testRecordStore(t)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		IngressReady: func() bool { return true },
		AuditSecret:  func(context.Context, string, string, string) error { return nil },
		scopeStopper: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	starter, ok := any(r).(interface {
		Start(context.Context, string, sandboxapi.StartRequest) (*sandboxapi.Sandbox, error)
	})
	if !ok {
		t.Fatal("Box runtime does not expose the shared Start operation")
	}
	rec := testRecord("alpha", "bx-000000000037")
	rec.Phase = "stopped"
	rec.Harness = "claudecode"
	rec.Project = t.TempDir()
	request := sandboxapi.StartRequest{LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
	createReq := sandboxapi.CreateRequest{Name: rec.Name, Backend: sandboxbackend.Box,
		Harness: rec.Harness, Project: rec.Project, LLM: request.LLM}
	admitted, err := r.admitCreate(context.Background(), cfg, createReq)
	if err != nil {
		t.Fatal(err)
	}
	rec.Pack, rec.Profile, rec.Mode = admitted.eff.Pack.Name, admitted.eff.Profile, admitted.eff.Workspace.Mode
	rec.Options, rec.RepoPolicyDigest = optionsFromCreate(createReq), admitted.repoDigest
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.mu.Unlock()
	for _, dir := range []string{filepath.Join(store.dataDir, "sandbox", "box-bin"),
		filepath.Join(r.boxRoot, rec.ID, "view"),
		filepath.Join(r.boxRoot, rec.ID, "agent", "home"),
		filepath.Join(r.boxRoot, rec.ID, "agent", "bin"),
		filepath.Join(r.boxRoot, rec.ID, "agent", "hook-failures"),
		filepath.Join(r.boxRoot, rec.ID, "private", "telemetry")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(store.dataDir, "sandbox", "box-bin", name), []byte("test-only binary"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.boxPinVerifier = func(string, string, string, string) error { return nil }
	r.renderLaunch = func(_ context.Context, _ *config.Config, _ sandboxapi.CreateRequest, admitted createAdmission,
		layout boxLayout) (compile.Rendered, error) {
		if admitted.name != rec.Name || layout.Root != filepath.Join(r.boxRoot, rec.ID) {
			t.Fatal("Start rendered a different Box identity")
		}
		return compile.Rendered{TOML: "name = 'box'\n", Policy: "permit true;\n"}, nil
	}
	done := make(chan error, 1)
	r.scopeStarter = func(_ context.Context, id, nonce string, _ []string) (string, <-chan error, error) {
		loaded := store.loadAll()
		if id != rec.ID || !validScopeInvocation(nonce) || loaded.unavailable || len(loaded.records) != 1 ||
			loaded.records[0].Phase != "creating" || loaded.records[0].ScopeNonce != nonce {
			t.Fatalf("Start entered a scope before saving its nonce: load errors=%v", loaded.errs)
		}
		return "0123456789abcdef0123456789abcdef", done, nil
	}
	view, err := starter.Start(context.Background(), rec.Name, request)
	if err != nil || view == nil || view.Phase != "ready" || view.ID != rec.ID {
		t.Fatalf("Start did not make the same Box ready: view=%+v err=%v", view, err)
	}
	if _, err := r.Stop(context.Background(), rec.Name); err != nil {
		t.Fatal(err)
	}
	done <- nil
	close(done)
}
