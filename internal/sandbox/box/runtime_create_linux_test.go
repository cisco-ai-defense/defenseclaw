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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

func emptyBoxMaskScan(context.Context) ([]workspace.MaskedPath, error) { return nil, nil }

func preparedFixtureRender(context.Context, boxLayout) (compile.Rendered, error) {
	return compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true\n"}, nil
}

func TestBoxPreparedCreatePublishesPrivateInputsBeforeOwnedScope(t *testing.T) {
	store := testRecordStore(t)
	bindings := testBoxBindingStore(t, store.dataDir)
	r, err := New(Options{DataDir: store.dataDir,
		Bindings:     bindings,
		AuditSecret:  func(context.Context, string, string, string) error { return nil },
		scopeStopper: func(context.Context, string, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000020")
	binDir := filepath.Join(store.dataDir, "sandbox", "box-bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("test-only binary"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.boxPinVerifier = func(string, string, string, string) error { return nil }
	done := make(chan error, 1)
	r.scopeStarter = func(_ context.Context, id, nonce string, _ []string) (string, <-chan error, error) {
		loaded := store.loadAll()
		if id != rec.ID || !validScopeInvocation(nonce) || loaded.unavailable || len(loaded.records) != 1 ||
			loaded.records[0].Phase != "creating" || loaded.records[0].ScopeNonce != nonce || loaded.records[0].BindingID == "" {
			t.Fatal("scope started before the creating intent and nonce were durable")
		}
		binding, err := bindings.Lookup(rec.Name)
		if err != nil || binding.ID != loaded.records[0].BindingID || binding.SandboxID != "box:"+rec.ID {
			t.Fatalf("scope started without its exact Box ingress binding: %v", err)
		}
		r.secretMu.Lock()
		secret := r.secrets[id].values["DEFENSECLAW_SANDBOX_TOKEN"]
		r.secretMu.Unlock()
		if secret == "" {
			t.Fatal("scope started without a private ingress bearer")
		}
		privateDir := filepath.Join(r.boxRoot, id, "private")
		for _, name := range []string{"box.toml", "policy.dw", "helper.cred"} {
			info, err := os.Lstat(filepath.Join(privateDir, name))
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				t.Fatalf("scope started before private input %s: %v", name, err)
			}
		}
		return "0123456789abcdef0123456789abcdef", done, nil
	}
	view, err := r.createPrepared(context.Background(), rec, preparedFixtureRender,
		map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}, emptyBoxMaskScan)
	if err != nil || view == nil || view.Phase != "ready" || view.ID != rec.ID {
		t.Fatalf("prepared Box create did not become ready: %+v, %v", view, err)
	}
	if _, err := r.Stop(context.Background(), rec.Name); err != nil {
		t.Fatal(err)
	}
	if listed := bindings.List(); len(listed) != 0 {
		t.Fatalf("stopped Box retained an active ingress bearer: %+v", listed)
	}
	done <- nil
	close(done)
}

func TestBoxPreparedCreateKeepsFailedPublicationHeld(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir,
		AuditSecret: func(context.Context, string, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000021")
	if _, err := r.createPrepared(context.Background(), rec, nil, nil, nil); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
		t.Fatalf("empty launch input = %v", err)
	}
	if r.records[rec.Name] != nil {
		t.Fatal("invalid launch input reserved a name")
	}
	// This valid-looking pair reaches the private layout, but the missing
	// audited credential values refuse before any scope can start.
	if _, err := r.createPrepared(context.Background(), rec, preparedFixtureRender,
		map[string]string{"BAD-NAME": "value"}, nil); err == nil {
		t.Fatal("invalid credential plan started Box")
	}
	if r.records[rec.Name] == nil {
		t.Fatal("failed prepared launch released its name")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "private", "helper.cred")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed credential plan left a capability: %v", err)
	}
	other := testRecord("beta", "bx-000000000022")
	if _, err := r.createPrepared(context.Background(), other, preparedFixtureRender,
		map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}, nil); err == nil {
		t.Fatal("missing installed Box binary started a scope")
	}
	if r.records[other.Name] == nil {
		t.Fatal("failed scope preparation released its name")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, other.ID, "private", "helper.cred")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed scope preparation left a capability: %v", err)
	}
	r.mu.Lock()
	unavailable := r.unavailable
	r.mu.Unlock()
	if unavailable {
		t.Fatal("ordinary credential cleanup made every Box name unavailable")
	}
	r.secretMu.Lock()
	_, active := r.secrets[other.ID]
	r.secretMu.Unlock()
	if active {
		t.Fatal("failed scope preparation left an active secret session")
	}
	third := testRecord("gamma", "bx-000000000023")
	if _, err := r.createPrepared(context.Background(), third,
		func(_ context.Context, layout boxLayout) (compile.Rendered, error) {
			if info, statErr := os.Lstat(layout.Private); statErr != nil || !info.IsDir() {
				t.Fatal("policy compilation ran before private layout publication")
			}
			return compile.Rendered{}, errors.New("test policy refusal")
		}, map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}, nil); err == nil {
		t.Fatal("policy compilation failure started Box")
	}
	if r.records[third.Name] == nil {
		t.Fatal("policy compilation failure released its name")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, third.ID, "private", "helper.cred")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy compilation failure installed a capability: %v", err)
	}
}

func TestBoxPreparedCreateRefusesCancelledOrIncompleteRender(t *testing.T) {
	for _, tc := range []struct {
		name          string
		render        func(context.Context, boxLayout) (compile.Rendered, error)
		wantCancelled bool
	}{
		{name: "empty", render: func(context.Context, boxLayout) (compile.Rendered, error) {
			return compile.Rendered{}, nil
		}},
		{name: "cancelled", render: func(ctx context.Context, _ boxLayout) (compile.Rendered, error) {
			if cancel, ok := ctx.Value(testCancelKey{}).(context.CancelFunc); ok {
				cancel()
			}
			return compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true\n"}, nil
		}, wantCancelled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := testRecordStore(t)
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx = context.WithValue(ctx, testCancelKey{}, context.CancelFunc(cancel))
			rec := testRecord("alpha", "bx-000000000023")
			_, err = r.createPrepared(ctx, rec, tc.render,
				map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}, nil)
			if err == nil || tc.wantCancelled && !errors.Is(err, context.Canceled) {
				t.Fatalf("render refusal = %v", err)
			}
			if r.Holds(rec.Name) != backend.Held {
				t.Fatal("render failure released its name")
			}
			for _, name := range []string{"box.toml", "policy.dw", "helper.cred"} {
				path := filepath.Join(r.boxRoot, rec.ID, "private", name)
				if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("render refusal published %s: %v", name, statErr)
				}
			}
		})
	}
}

type testCancelKey struct{}
