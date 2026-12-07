//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func unrestrictedBoxTestHost(r *Runtime) {
	r.appArmorRead = func(string) ([]byte, error) { return []byte("0\n"), nil }
}

func TestBoxAPICreateAdmitsBeforeDurableRenderAndKeepsFailureHeld(t *testing.T) {
	store := testRecordStore(t)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(r)
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(),
		LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
			Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
	if _, err := r.Create(context.Background(), req); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		r.Holds(req.Name) != backend.NotHeld {
		t.Fatalf("missing launch renderer reserved a Box name: %v", err)
	}
	rendered := false
	r.renderLaunch = func(_ context.Context, _ *config.Config, _ sandboxapi.CreateRequest, admitted createAdmission,
		layout boxLayout) (compile.Rendered, error) {
		rendered = true
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Name != admitted.name ||
			loaded.records[0].ID == "" || loaded.records[0].Phase != "creating" {
			t.Fatal("Box policy rendered before the creating intent was durable")
		}
		if info, err := os.Lstat(layout.Private); err != nil || !info.IsDir() {
			t.Fatal("Box policy rendered before the private layout existed")
		}
		return compile.Rendered{}, errors.New("test compiler refusal")
	}
	missing := req
	missing.LLM = nil
	if _, err := r.Create(context.Background(), missing); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) || rendered ||
		r.Holds(req.Name) != backend.NotHeld {
		t.Fatalf("Box admission made a pre-credential side effect: %v", err)
	}
	if _, err := r.Create(context.Background(), req); err == nil || !rendered || r.Holds(req.Name) != backend.Held {
		t.Fatalf("Box failed render did not retain its durable name: rendered=%t err=%v", rendered, err)
	}
	if err := r.discardUnstarted(req.Name); err != nil || r.Holds(req.Name) != backend.NotHeld {
		t.Fatalf("Box failed render could not be discarded: %v", err)
	}
}

func TestBoxAPICreateMintsOwnedIngressBeforeRendering(t *testing.T) {
	store := testRecordStore(t)
	bindings := testBoxBindingStore(t, store.dataDir)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		Bindings: bindings, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(r)
	r.renderLaunch = func(_ context.Context, _ *config.Config, _ sandboxapi.CreateRequest,
		_ createAdmission, layout boxLayout) (compile.Rendered, error) {
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].BindingID == "" {
			t.Fatal("Box rendered before the ingress binding ID was durable")
		}
		binding, err := bindings.Lookup(loaded.records[0].Name)
		if err != nil || binding.ID != loaded.records[0].BindingID || binding.SandboxID != "box:"+loaded.records[0].ID ||
			binding.Connector != "codex" || binding.AgentVersion == "" || binding.HookContractID == "" ||
			binding.Workdir.Mode != sandboxauth.WorkdirMount ||
			len(binding.Workdir.Mounts) != 1 || binding.Workdir.Mounts[0].HostPath != loaded.records[0].Project {
			t.Fatalf("render saw a foreign or incomplete binding: %v", err)
		}
		if layout.Private == "" {
			t.Fatal("render has no private layout")
		}
		return compile.Rendered{}, errors.New("test renderer stopped before launch")
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "codex", Project: t.TempDir(),
		LLM: &sandboxapi.LLMCredential{Profile: profiles.OpenAIID,
			Credentials: map[string]string{"OPENAI_API_KEY": "fixture-value"}}}
	if _, err := r.Create(t.Context(), req); err == nil {
		t.Fatal("test renderer refusal was lost")
	}
	if got := r.Holds(req.Name); got != backend.Held {
		t.Fatalf("failed render did not hold its minted name: %v", got)
	}
	if err := r.discardUnstarted(req.Name); err != nil {
		t.Fatal(err)
	}
	if listed := bindings.List(); len(listed) != 0 {
		t.Fatalf("discard left the ingress binding active: %+v", listed)
	}
}

func TestBoxAPICreateBindingMasksTheSameWorkspaceSecret(t *testing.T) {
	store := testRecordStore(t)
	bindings := testBoxBindingStore(t, store.dataDir)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("fixture-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "README.md"), []byte("benign fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		Bindings: bindings, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(r)
	renderRefusal := errors.New("test render stopped before launch")
	r.renderLaunch = func(_ context.Context, _ *config.Config, _ sandboxapi.CreateRequest, admitted createAdmission, _ boxLayout) (compile.Rendered, error) {
		if !slices.ContainsFunc(admitted.masked, func(mask workspace.MaskedPath) bool { return mask.Rel == ".env" }) {
			t.Fatal("renderer did not receive the same workspace mask snapshot")
		}
		return compile.Rendered{}, renderRefusal
	}
	req := sandboxapi.CreateRequest{Name: "masked", Harness: "codex", Project: project,
		LLM: &sandboxapi.LLMCredential{Profile: profiles.OpenAIID,
			Credentials: map[string]string{"OPENAI_API_KEY": "fixture-value"}}}
	if _, err := r.Create(t.Context(), req); !errors.Is(err, renderRefusal) {
		t.Fatalf("test render did not run: %v", err)
	}
	binding, err := bindings.Lookup(req.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(binding.Workdir.Masks, filepath.Join(project, ".env")) {
		t.Fatal("Box binding did not hide the workspace secret from gateway file views")
	}
	view := sandboxauth.NewFSView(binding, nil)
	if _, _, err := view.ReadFile(filepath.Join(project, ".env"), 1024); !errors.Is(err, sandboxauth.ErrMasked) {
		t.Fatalf("gateway read of Box-masked secret was not refused: %v", err)
	}
	if data, _, err := view.ReadFile(filepath.Join(project, "README.md"), 1024); err != nil || string(data) != "benign fixture\n" {
		t.Fatalf("gateway read of benign workspace file changed: %v", err)
	}
}

func TestBoxAPICreateScansMasksEvenWithoutBindingStore(t *testing.T) {
	store := testRecordStore(t)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("fixture-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	unrestrictedBoxTestHost(r)
	renderRefusal := errors.New("test render stopped before launch")
	r.renderLaunch = func(_ context.Context, _ *config.Config, _ sandboxapi.CreateRequest, admitted createAdmission, _ boxLayout) (compile.Rendered, error) {
		if !slices.ContainsFunc(admitted.masked, func(mask workspace.MaskedPath) bool { return mask.Rel == ".env" }) {
			t.Fatal("renderer omitted a workspace secret without a binding store")
		}
		return compile.Rendered{}, renderRefusal
	}
	req := sandboxapi.CreateRequest{Name: "masked", Harness: "codex", Project: project,
		LLM: &sandboxapi.LLMCredential{Profile: profiles.OpenAIID,
			Credentials: map[string]string{"OPENAI_API_KEY": "fixture-value"}}}
	if _, err := r.Create(t.Context(), req); !errors.Is(err, renderRefusal) {
		t.Fatalf("test render did not run: %v", err)
	}
}

func TestBoxCreateRestrictedUserNSRefusesBeforeReservation(t *testing.T) {
	store := testRecordStore(t)
	bindings := testBoxBindingStore(t, store.dataDir)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg },
		Bindings: bindings, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	r.appArmorRead = func(string) ([]byte, error) { return []byte("1\n"), nil }
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		t.Fatal("restricted host reached the Box renderer")
		return compile.Rendered{}, nil
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "codex", Project: t.TempDir(),
		LLM: &sandboxapi.LLMCredential{Profile: profiles.OpenAIID,
			Credentials: map[string]string{"OPENAI_API_KEY": "fixture-value"}}}
	if _, err := r.Create(t.Context(), req); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		!strings.Contains(err.Error(), "restricted user namespaces") ||
		r.Holds(req.Name) != backend.NotHeld || len(store.loadAll().records) != 0 || len(bindings.List()) != 0 {
		t.Fatalf("restricted host reserved a Box identity or binding: %v", err)
	}
}

func TestBoxCreateRefusesBeforeReserveWithoutIngress(t *testing.T) {
	store := testRecordStore(t)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	r, err := New(Options{DataDir: store.dataDir, Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	r.renderLaunch = func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error) {
		t.Fatal("Box rendered without a listener")
		return compile.Rendered{}, nil
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(),
		LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
			Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
	if _, err := r.Create(t.Context(), req); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		r.Holds(req.Name) != backend.NotHeld || len(store.loadAll().records) != 0 {
		t.Fatalf("unavailable ingress reserved a Box name: %v", err)
	}
}
