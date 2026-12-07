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
	called, priorPhase := false, ""
	err = r.beginScopeLaunchWithReady(context.Background(), reserved,
		func(context.Context, string, string) (string, error) {
			return "0123456789abcdef0123456789abcdef", nil
		}, func(ready *record) {
			called = true
			priorPhase = r.records[ready.Name].Phase
			r.watchedScopes[ready.Name] = scopeIdentity{
				id: ready.ID, nonce: ready.ScopeNonce, invocation: ready.ScopeInvocation,
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if !called || priorPhase != "creating" || r.records[rec.Name].Phase != "ready" {
		t.Fatalf("scope watcher did not precede ready publication: called=%t prior=%s final=%s",
			called, priorPhase, r.records[rec.Name].Phase)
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
