//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxStopKeepsScopeIdentityUntilVerifiedKill(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "stopped", true: "uncertain"}[fail], func(t *testing.T) {
			store := testRecordStore(t)
			rec := testRecord("alpha", "bx-000000000011")
			rec.Phase = "ready"
			rec.StartedAt = time.Now().UTC()
			rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
			rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
			stops := 0
			rt, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
				stops++
				if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
					t.Fatal("Stop used a different scope identity")
				}
				loaded := store.loadAll()
				if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" {
					t.Fatal("Stop changed the durable record before the cgroup result")
				}
				if fail {
					return errors.New("scope could not be killed")
				}
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.save(rec); err != nil {
				t.Fatal(err)
			}
			rt.records[rec.Name] = rec
			got, err := rt.Stop(context.Background(), rec.Name)
			if stops != 1 {
				t.Fatalf("scope stops = %d, want 1", stops)
			}
			loaded := store.loadAll()
			if loaded.unavailable || len(loaded.records) != 1 {
				t.Fatalf("record unavailable after Stop: %+v", loaded)
			}
			if fail {
				if err == nil || got != nil || rt.Holds("other") != backend.Unavailable ||
					loaded.records[0].ScopeNonce != rec.ScopeNonce || loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
					t.Fatalf("failed Stop released a scope: view=%+v err=%v record=%+v", got, err, loaded.records[0])
				}
			} else if err != nil || got == nil || got.Phase != "stopped" ||
				loaded.records[0].Phase != "stopped" || loaded.records[0].ScopeNonce != "" ||
				loaded.records[0].ScopeInvocation != "" || rt.Holds(rec.Name) != backend.Held {
				t.Fatalf("verified Stop did not durably stop: view=%+v err=%v record=%+v", got, err, loaded.records[0])
			}
		})
	}
}

func TestBoxStopRefusesUnknownName(t *testing.T) {
	store := testRecordStore(t)
	rt, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rt.Stop(context.Background(), "missing"); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("unknown name: view=%+v err=%v", got, err)
	}
}

func TestBoxRecoveredLaunchNonceWithoutInvocationStaysQuarantined(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000012")
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stops := 0
	rt, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		stops++
		if id != rec.ID || nonce != rec.ScopeNonce || invocation != "" {
			t.Fatal("recovery lost the crash-window identity")
		}
		return nil // An absent unit now cannot rule out a delayed manager start.
	}})
	if err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if stops != 1 || !rt.unavailable || rt.Holds("other") != backend.Unavailable ||
		loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].ScopeNonce != rec.ScopeNonce || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("ambiguous recovery released the name: stops=%d unavailable=%t record=%+v", stops, rt.unavailable, loaded.records)
	}
}
