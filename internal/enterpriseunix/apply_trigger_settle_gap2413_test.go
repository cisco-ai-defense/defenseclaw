//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterpriseunix

import (
	"context"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// holdLockWhileApplying models the apply trigger an ensure starts: the
// apply unit runs and holds the lifecycle lock for hold, longer than the
// lock wait, then both end.
func holdLockWhileApplying(t *testing.T, h *testHost, hold time.Duration) {
	t.Helper()
	lock, err := h.env.acquireLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unit := unitApplyService
	if h.env.GOOS == "darwin" {
		unit = labelApply
	}
	h.services.mu.Lock()
	h.services.activating = map[string]bool{unit: true}
	h.services.mu.Unlock()
	go func() {
		time.Sleep(hold)
		lock.release()
		h.services.mu.Lock()
		delete(h.services.activating, unit)
		h.services.mu.Unlock()
	}()
}

// TestGAP2413VerifyAndUninstallWaitForTheApplyTriggerAnEnsureStarted: on
// managed macOS every config-changing ensure starts the apply trigger, whose
// own ensure takes 20 to 30 s. verify run at once exited 75 "verify failed"
// lifecycle_busy and uninstall exited lifecycle_busy after the 5 s lock wait,
// on a healthy host (GAP-2413, GAP-2371). Both wait for the apply trigger
// (ApplyTriggerSettle), then check or remove.
func TestGAP2413VerifyAndUninstallWaitForTheApplyTriggerAnEnsureStarted(t *testing.T) {
	// The test fakes model the linux apply unit (activating); the darwin job
	// state check is the same pre-existing applyTriggerRunning.
	for _, goos := range []string{"linux"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			h.env.ApplyTriggerSettle = 5 * time.Second // the lock wait stays 300 ms
			writeFreshLedger(t, h)
			holdLockWhileApplying(t, h, time.Second)
			if r := h.run(Options{Action: ActionVerify}); !r.OK {
				t.Fatalf("verify right after the apply trigger started: %+v", r.Errors)
			}
			holdLockWhileApplying(t, h, time.Second)
			if r := h.run(Options{Action: ActionUninstall}); !r.OK {
				t.Fatalf("uninstall right after the apply trigger started: %+v", r.Errors)
			}
		})
	}
}

// TestGAP2413ProductionEnvWaitsForTheApplyTrigger: the production Env waits
// longer for the apply trigger than its 5 s lock wait.
func TestGAP2413ProductionEnvWaitsForTheApplyTrigger(t *testing.T) {
	env, err := NewEnv(CurrentGOOS(), "0.0.0-test")
	if err != nil {
		t.Skip(err)
	}
	if env.ApplyTriggerSettle < time.Minute || env.ApplyTriggerSettle <= DefaultLockWait {
		t.Fatalf("apply trigger settle wait %v", env.ApplyTriggerSettle)
	}
}

// darwinRunningApplyServices wraps a ServiceManager so an active labelApply
// reports State "running" on darwin (matching launchctl print output).
type darwinRunningApplyServices struct {
	ServiceManager
	fake *fakeServices
}

func (d darwinRunningApplyServices) Status(ctx context.Context, u Unit) (enterprisestatus.Service, error) {
	st, err := d.ServiceManager.Status(ctx, u)
	if err != nil {
		return st, err
	}
	d.fake.mu.Lock()
	activating := d.fake.activating[u.Name]
	d.fake.mu.Unlock()
	if u.Name == labelApply && activating {
		st.State = "running"
	}
	return st, nil
}

// TestGAP2413VerifyAndUninstallSettleWhenApplyTriggerStartsDuringLockWait:
// on macOS and Linux the launchd/systemd apply trigger can start right after
// verify or uninstall's initial waitForApplyTriggerFor returned false, holding
// the lifecycle lock for longer than LockTimeout (5 s). acquireLockSettlingApplyTrigger
// must keep waiting within ApplyTriggerSettle instead of exiting 75 lifecycle_busy.
func TestGAP2413VerifyAndUninstallSettleWhenApplyTriggerStartsDuringLockWait(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			if goos == "darwin" {
				h.env.Services = darwinRunningApplyServices{ServiceManager: h.services, fake: h.services}
			}
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			h.env.LockTimeout = 200 * time.Millisecond
			h.env.ApplyTriggerSettle = 5 * time.Second
			writeFreshLedger(t, h)

			unit := unitApplyService
			if goos == "darwin" {
				unit = labelApply
			}
			// Acquire lock first WITHOUT setting activating yet so the initial
			// waitForApplyTriggerFor returns false; then mark the apply trigger
			// running while the lock is held for 3x LockTimeout.
			startLateApply := func() {
				lock, err := h.env.acquireLock(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					time.Sleep(50 * time.Millisecond)
					h.services.mu.Lock()
					h.services.activating = map[string]bool{unit: true}
					h.services.mu.Unlock()
					time.Sleep(600 * time.Millisecond)
					lock.release()
					h.services.mu.Lock()
					delete(h.services.activating, unit)
					h.services.mu.Unlock()
				}()
			}

			startLateApply()
			if r := h.run(Options{Action: ActionVerify}); !r.OK {
				t.Fatalf("verify failed during late-starting apply trigger: %+v", r.Errors)
			}
			startLateApply()
			if r := h.run(Options{Action: ActionUninstall}); !r.OK {
				t.Fatalf("uninstall failed during late-starting apply trigger: %+v", r.Errors)
			}
		})
	}
}
