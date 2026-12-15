// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func waitForBoxIngressContainment(t *testing.T, r *Runtime, done <-chan error, limit time.Duration) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for {
		r.mu.Lock()
		lost := r.ingressLost
		r.mu.Unlock()
		if lost {
			if got := r.Holds("unrelated"); got != backend.NotHeld {
				t.Fatalf("Box ingress loss hid an unrelated backend name: hold=%v", got)
			}
			return
		}
		select {
		case err := <-done:
			t.Fatalf("Box runtime ended before daemon shutdown: %v", err)
		case <-deadline.C:
			t.Fatal("Box did not contain ingress loss")
		case <-ticker.C:
		}
	}
}

func finishBoxIngressLoss(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ingress loss returned a clean shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Box runtime did not stop after daemon shutdown")
	}
}

func TestBoxRuntimeRepairsAConservativeNameHold(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	r.Phase = "stopped"
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte("{broken")); err != nil {
		t.Fatal(err)
	}
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.Holds(r.Name); got != backend.Held {
		t.Fatalf("malformed Box record hold = %v", got)
	}
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	if got := rt.RefreshHold(r.Name); got != backend.Held || rt.records[r.Name] == nil || rt.records[r.Name].ID != r.ID {
		t.Fatalf("repaired record was not installed before hold cleared: hold=%v record=%+v", got, rt.records[r.Name])
	}
	if got := rt.Holds("other"); got != backend.NotHeld {
		t.Fatalf("unrelated name is held: %v", got)
	}
}

func TestBoxRuntimeRequiresCleanAbsoluteDataDirectory(t *testing.T) {
	for _, path := range []string{"relative-data", t.TempDir() + string(filepath.Separator) + "child" + string(filepath.Separator) + ".."} {
		if rt, err := New(Options{DataDir: path}); err == nil || rt != nil {
			t.Fatalf("runtime accepted unsafe data directory %q: runtime=%+v err=%v", path, rt, err)
		}
	}
	s := testRecordStore(t)
	if rt, err := New(Options{DataDir: s.dataDir}); err != nil || rt == nil {
		t.Fatalf("runtime refused a clean absolute private data directory: runtime=%+v err=%v", rt, err)
	}
}

func TestBoxRuntimeReleasesRemovedMalformedName(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte("{broken")); err != nil {
		t.Fatal(err)
	}
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := rt.RefreshHold(r.Name); got != backend.NotHeld {
		t.Fatalf("removed malformed record still held: %v", got)
	}
}

func TestBoxRuntimeRefusesBadProject(t *testing.T) {
	s := testRecordStore(t)
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateName(sandboxapi.CreateRequest{Project: "relative"}); err == nil {
		t.Fatal("relative project was accepted")
	}
	if got, err := rt.CreateName(sandboxapi.CreateRequest{Name: " named "}); err != nil || got != "named" {
		t.Fatalf("explicit name = %q, %v", got, err)
	}
}

func TestBoxRuntimeRunEndsOnContextAndCannotStartTwice(t *testing.T) {
	s := testRecordStore(t)
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := rt.Run(context.Background()); err == nil {
		t.Fatal("second Box runtime Run started")
	}
	project := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if name, err := rt.CreateName(sandboxapi.CreateRequest{Project: project}); err != nil || name == "" {
		t.Fatalf("unnamed create name = %q, %v", name, err)
	}
}

func TestBoxRunContainsOnIngressLoss(t *testing.T) {
	store := testRecordStore(t)
	var ingress atomic.Bool
	ingress.Store(true)
	observed := make(chan struct{}, 1)
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		// Load before signalling observed so the test goroutine cannot flip
		// ingress to false before Run records seenLive on its initial probe.
		live := ingress.Load()
		if live {
			select {
			case observed <- struct{}{}:
			default:
			}
		}
		return live
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("Box runtime did not inspect ingress health")
	}
	ingress.Store(false)
	waitForBoxIngressContainment(t, r, done, 2*time.Second)
	finishBoxIngressLoss(t, cancel, done)
}

func TestBoxRunContainsBriefIngressBeforeFirstPoll(t *testing.T) {
	store := testRecordStore(t)
	var ingress atomic.Bool
	ingress.Store(true)
	r, err := New(Options{DataDir: store.dataDir, IngressReady: ingress.Load})
	if err != nil {
		t.Fatal(err)
	}
	// A create can observe the live listener before Run's first poll.
	if !r.ingressLive() {
		t.Fatal("fixture did not observe the listener")
	}
	ingress.Store(false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	waitForBoxIngressContainment(t, r, done, time.Second)
	finishBoxIngressLoss(t, cancel, done)
}

func TestBoxRunKeepsServingAfterOneIngressProbeMiss(t *testing.T) {
	store := testRecordStore(t)
	var calls atomic.Int32
	missed := make(chan struct{})
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		if calls.Add(1) == 2 {
			close(missed)
			return false
		}
		return true
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-missed:
	case <-time.After(time.Second):
		t.Fatal("Box runtime did not probe ingress")
	}
	select {
	case err := <-done:
		t.Fatalf("one missed listener probe stopped Box: %v", err)
	case <-time.After(350 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("normal shutdown after recovered listener probe: %v", err)
	}
}

func TestBoxRunContainsAlternatingIngressMisses(t *testing.T) {
	store := testRecordStore(t)
	var calls atomic.Int32
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		n := calls.Add(1)
		return n != 2 && n != 4
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	waitForBoxIngressContainment(t, r, done, time.Second)
	finishBoxIngressLoss(t, cancel, done)
}

func TestBoxRunContainsTwoSlowIngressMisses(t *testing.T) {
	store := testRecordStore(t)
	var calls atomic.Int32
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		if calls.Add(1) == 1 {
			return true
		}
		time.Sleep(1100 * time.Millisecond)
		return false
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	waitForBoxIngressContainment(t, r, done, 4*time.Second)
	finishBoxIngressLoss(t, cancel, done)
}

func TestBoxRunForgetsIsolatedIngressMisses(t *testing.T) {
	store := testRecordStore(t)
	var calls atomic.Int32
	afterSecond := make(chan struct{})
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		n := calls.Add(1)
		if n == 15 {
			close(afterSecond)
		}
		return n != 2 && n != 14
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-afterSecond:
	case <-time.After(3 * time.Second):
		t.Fatal("Box did not complete the listener probe window")
	}
	select {
	case err := <-done:
		t.Fatalf("isolated listener misses stopped Box: %v", err)
	case <-time.After(250 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("normal shutdown after isolated misses: %v", err)
	}
}

func TestBoxRuntimeShutdownHoldSurvivesRefresh(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runtime.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := runtime.RefreshHold("another-name"); got != backend.Unavailable {
		t.Fatalf("RefreshHold reopened a closed Box runtime: %v", got)
	}
}

func TestBoxRuntimeShutdownHoldsNameWhileReloadBusy(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	runtime.reloadMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	got := backend.NotHeld
	for time.Now().Before(deadline) {
		got = runtime.Holds("another-name")
		if got == backend.Unavailable {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	runtime.reloadMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got != backend.Unavailable {
		t.Fatalf("cancellation left Box names routable while reload was busy: %v", got)
	}
}
