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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxPreparedCreatePublishesPrivateInputsBeforeOwnedScope(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir,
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
			loaded.records[0].Phase != "creating" || loaded.records[0].ScopeNonce != nonce {
			t.Fatal("scope started before the creating intent and nonce were durable")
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
	view, err := r.createPrepared(context.Background(), rec,
		compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true\n"},
		map[string]string{"ANTHROPIC_API_KEY": "fixture-value"})
	if err != nil || view == nil || view.Phase != "ready" || view.ID != rec.ID {
		t.Fatalf("prepared Box create did not become ready: %+v, %v", view, err)
	}
	if _, err := r.Stop(context.Background(), rec.Name); err != nil {
		t.Fatal(err)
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
	if _, err := r.createPrepared(context.Background(), rec, compile.Rendered{}, nil); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
		t.Fatalf("empty launch input = %v", err)
	}
	if r.records[rec.Name] != nil {
		t.Fatal("invalid launch input reserved a name")
	}
	// This valid-looking pair reaches the private layout, but the missing
	// audited credential values refuse before any scope can start.
	if _, err := r.createPrepared(context.Background(), rec,
		compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true\n"},
		map[string]string{"BAD-NAME": "value"}); err == nil {
		t.Fatal("invalid credential plan started Box")
	}
	if r.records[rec.Name] == nil {
		t.Fatal("failed prepared launch released its name")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "private", "helper.cred")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed credential plan left a capability: %v", err)
	}
	other := testRecord("beta", "bx-000000000022")
	if _, err := r.createPrepared(context.Background(), other,
		compile.Rendered{TOML: "name = 'test'\n", Policy: "permit true\n"},
		map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}); err == nil {
		t.Fatal("missing installed Box binary started a scope")
	}
	if r.records[other.Name] == nil {
		t.Fatal("failed scope preparation released its name")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, other.ID, "private", "helper.cred")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed scope preparation left a capability: %v", err)
	}
	r.secretMu.Lock()
	_, active := r.secrets[other.ID]
	r.secretMu.Unlock()
	if active {
		t.Fatal("failed scope preparation left an active secret session")
	}
}
