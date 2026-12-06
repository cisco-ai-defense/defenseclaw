//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
)

func TestBoxRuntimeRecoversUnstartedCreatingRecordWithoutScopeStop(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000013")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stops := 0
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		stops++
		return errors.New("there is no scope to stop")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if stops != 0 || runtime.unavailable || runtime.Holds(rec.Name) != backend.Held ||
		runtime.Holds("another-name") != backend.NotHeld {
		t.Fatalf("prelaunch record was treated as a live uncertain scope: stops=%d unavailable=%t", stops, runtime.unavailable)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runtime.Run(ctx); err != nil || stops != 0 {
		t.Fatalf("shutdown tried to stop a scope that never started: stops=%d err=%v", stops, err)
	}
}
