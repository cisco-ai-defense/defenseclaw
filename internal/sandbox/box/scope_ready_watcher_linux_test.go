//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"testing"
)

func TestBoxScopeWatcherPrecedesReadyPublication(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000201")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	called, locked, priorPhase := false, false, ""
	err = r.beginScopeLaunchWithReady(context.Background(), reserved,
		func(context.Context, string, string) (string, error) {
			return "0123456789abcdef0123456789abcdef", nil
		}, func(ready *record) {
			called = true
			if r.mu.TryLock() {
				r.mu.Unlock()
			} else {
				locked = true
			}
			priorPhase = r.records[ready.Name].Phase
			r.watchedScopes[ready.Name] = scopeIdentity{
				id: ready.ID, nonce: ready.ScopeNonce, invocation: ready.ScopeInvocation,
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if !called || !locked || priorPhase != "creating" || r.records[rec.Name].Phase != "ready" {
		t.Fatalf("scope watcher did not precede ready publication under the runtime lock: called=%t locked=%t prior=%s final=%s",
			called, locked, priorPhase, r.records[rec.Name].Phase)
	}
}

func TestBoxScopeAbortClearsPublishedWatcher(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000202")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	ctx := cancelOnReadyRecord{Context: context.Background(), store: store}
	err = r.beginScopeLaunchWithReady(ctx, reserved,
		func(context.Context, string, string) (string, error) {
			return "0123456789abcdef0123456789abcdef", nil
		}, func(ready *record) {
			called = true
			r.watchedScopes[ready.Name] = scopeIdentity{
				id: ready.ID, nonce: ready.ScopeNonce, invocation: ready.ScopeInvocation,
			}
		})
	if err == nil || !called || r.watchedScopes[rec.Name] != (scopeIdentity{}) || r.records[rec.Name].Phase == "ready" {
		t.Fatalf("aborted scope left a live watcher: called=%t watched=%+v phase=%s err=%v",
			called, r.watchedScopes[rec.Name], r.records[rec.Name].Phase, err)
	}
}

func TestBoxScopeAbortWithdrawsWatcherBeforeStop(t *testing.T) {
	store := testRecordStore(t)
	const name = "alpha"
	var r *Runtime
	stopped, watchedDuringStop := false, true
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		r.mu.Lock()
		_, watchedDuringStop = r.watchedScopes[name]
		r.mu.Unlock()
		stopped = true
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := r.reserveCreatingRecord(testRecord(name, "bx-000000000203"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := cancelOnReadyRecord{Context: context.Background(), store: store}
	err = r.beginScopeLaunchWithReady(ctx, reserved,
		func(context.Context, string, string) (string, error) {
			return "0123456789abcdef0123456789abcdef", nil
		}, func(ready *record) {
			r.watchedScopes[ready.Name] = scopeIdentity{
				id: ready.ID, nonce: ready.ScopeNonce, invocation: ready.ScopeInvocation,
			}
		})
	if err == nil || !stopped || watchedDuringStop {
		t.Fatalf("late abort kept the ready watcher admitted while its scope stopped: stopped=%t watched=%t err=%v",
			stopped, watchedDuringStop, err)
	}
}
