// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// logRecorder collects a daemon's log lines.
type logRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (l *logRecorder) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logRecorder) count(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

// A contract-3 daemon takes CurrentPolicy.Suspended as a reversible
// suspension: the sandbox's new connections are refused with the
// Emergency Stop's words, the registration stays (never revoked), the
// manager's gate refuses its runs, and an answer without it gives the
// egress back. A 410 ReasonEmergencyStop is never the end of a
// registration; a 410 revocation still is.
func TestSandboxDaemonEmergencySuspensionIsReversible(t *testing.T) {
	f := newFreshFixture(t)
	if _, off := f.confirm(); off != nil {
		t.Fatalf("before the stop: %+v", off)
	}
	suspended := &sandboxrelay.SuspendedPolicy{Reason: sandboxrelay.ReasonEmergencyStop, Message: "INC-42: pause agents",
		DirectiveID: "es-halt-1", Mode: "halt"}
	f.set(sandboxrelay.CurrentPolicy{V: 1, Generation: 99, Digest: "sha256:v1", Suspended: suspended}, nil)
	f.d.observeGeneration("reg-1", 99)
	_, off := f.confirm()
	if off == nil || off.Allowed || off.Category != egress.CategoryEgressOff || off.Source != egress.SourceAdmin ||
		!strings.Contains(off.Reason, "Emergency Stop") || !strings.Contains(off.Reason, "INC-42") {
		t.Fatalf("a suspended sandbox's connection = %+v", off)
	}
	r, _ := f.d.regs.get("dc-a")
	if r.Revoked || r.Suspended == nil || r.Suspended.DirectiveID != "es-halt-1" {
		t.Fatalf("registration under the suspension = %+v", r)
	}
	if why := f.d.emergencyGate("dc-a", "claudecode"); !strings.Contains(why, "INC-42") {
		t.Fatalf("the manager's gate under the suspension = %q", why)
	}
	// Within the verdict's lease the gateway is not asked again.
	calls := f.calls.Load()
	if _, off := f.confirm(); off == nil || f.calls.Load() != calls {
		t.Fatalf("within the lease: off %+v, calls %d -> %d", off, calls, f.calls.Load())
	}

	// A start or restart refused for Emergency Stop is no revocation.
	if _, gone := registrationGone(&sandboxrelay.Error{Status: http.StatusGone, Reason: sandboxrelay.ReasonEmergencyStop}); gone {
		t.Fatal("a 410 sandbox_emergency_stop ended the registration")
	}
	if _, gone := registrationGone(&sandboxrelay.Error{Status: http.StatusGone, Reason: sandboxrelay.ReasonRegistrationRevoked}); !gone {
		t.Fatal("a 410 revocation no longer ends the registration")
	}
	esErr := managedRelayError(&sandboxrelay.Error{Status: http.StatusGone, Reason: sandboxrelay.ReasonEmergencyStop,
		Message: sandboxapi.EmergencyStopMessage("INC-42")})
	if !sandboxapi.IsEmergencyStop(esErr) || !strings.Contains(esErr.Error(), "Emergency Stop") {
		t.Fatalf("a refused start reaches the CLI as %v", esErr)
	}

	// Released: the next confirmation after the lease allows again.
	f.set(sandboxrelay.CurrentPolicy{V: 1, Generation: 7, Digest: "sha256:v1"}, nil)
	time.Sleep(sandboxEgressLease + 50*time.Millisecond)
	if _, off := f.confirm(); off != nil {
		t.Fatalf("after the release: %+v", off)
	}
	r, _ = f.d.regs.get("dc-a")
	if r.Revoked || r.Suspended != nil {
		t.Fatalf("registration after the release = %+v", r)
	}
	if why := f.d.emergencyGate("dc-a", "claudecode"); why != "" {
		t.Fatalf("the manager's gate after the release = %q", why)
	}
}

// At contain and terminate (Suspended.Stop) the poll stops the suspended
// sandbox, and asks again on every poll that finds it suspended and
// running, so a failed stop is never dropped; at halt it only cuts the
// egress.
func TestSandboxDaemonEmergencyStopOnThePoll(t *testing.T) {
	f := newFreshFixture(t)
	var log logRecorder
	f.d.logf = log.logf
	f.set(sandboxrelay.CurrentPolicy{V: 1, Generation: 99, Digest: "sha256:v1", Suspended: &sandboxrelay.SuspendedPolicy{
		Reason: sandboxrelay.ReasonEmergencyStop, Message: "INC-42", DirectiveID: "es-halt-1", Mode: "halt"}}, nil)
	f.d.pollOnce(context.Background())
	if n := log.count("stop dc-a for Emergency Stop") + log.count("stopped dc-a for Emergency Stop"); n != 0 {
		t.Fatalf("halt stopped the sandbox (%d)", n)
	}
	if r, _ := f.d.regs.get("dc-a"); r.Suspended == nil || r.Revoked {
		t.Fatalf("halt: %+v", r)
	}

	f.set(sandboxrelay.CurrentPolicy{V: 1, Generation: 98, Digest: "sha256:v1", Suspended: &sandboxrelay.SuspendedPolicy{
		Reason: sandboxrelay.ReasonEmergencyStop, Message: "INC-42", DirectiveID: "es-contain-1", Mode: "contain", Stop: true}}, nil)
	f.d.pollOnce(context.Background())
	// The fixture's manager runs no sandbox, so the stop fails; the next
	// poll tries again.
	first := log.count("stop dc-a for Emergency Stop") + log.count("stopped dc-a for Emergency Stop")
	if first != 1 {
		t.Fatalf("contain: %d stops, want 1 (%v)", first, log.lines)
	}
	f.d.pollOnce(context.Background())
	if again := log.count("stop dc-a for Emergency Stop") + log.count("stopped dc-a for Emergency Stop"); again != 2 {
		t.Fatalf("the next poll did not stop the still-suspended sandbox again: %d", again)
	}
	if r, _ := f.d.regs.get("dc-a"); r.Revoked {
		t.Fatal("an emergency stop revoked the registration")
	}
}

// Latent bug (b): a revoked registration whose sandbox's stop failed was
// skipped by every later poll, so the sandbox ran on. The poll now tries the
// stop again until it succeeds, and drops it once the registration is no
// longer that sandbox's.
func TestSandboxDaemonPollRetriesFailedRevokedStops(t *testing.T) {
	f := newFreshFixture(t)
	var log logRecorder
	f.d.logf = log.logf
	f.set(sandboxrelay.CurrentPolicy{}, &sandboxrelay.Error{Status: http.StatusGone, Reason: sandboxrelay.ReasonRegistrationRevoked})
	stops := func() int {
		return log.count("stop dc-a after its registration was revoked") + log.count("stopped dc-a: its managed registration was revoked")
	}
	f.d.pollOnce(context.Background())
	if got := stops(); got != 1 {
		t.Fatalf("first poll: %d stops (%v)", got, log.lines)
	}
	if _, pending := f.d.failedStops.Load("dc-a"); !pending {
		t.Fatal("a failed stop was not kept for the next poll")
	}
	f.d.pollOnce(context.Background())
	if got := stops(); got != 2 {
		t.Fatalf("second poll did not retry the failed stop: %d", got)
	}
	// The name holds another registration now: the old stop is dropped.
	r, _ := f.d.regs.get("dc-a")
	r.ID, r.Revoked = "reg-2", false
	if err := f.d.regs.put(r); err != nil {
		t.Fatal(err)
	}
	f.set(sandboxrelay.CurrentPolicy{V: 1, Generation: 7, Digest: "sha256:v1"}, nil)
	f.d.pollOnce(context.Background())
	if got := stops(); got != 2 {
		t.Fatalf("a stale failed stop was retried: %d", got)
	}
	if _, pending := f.d.failedStops.Load("dc-a"); pending {
		t.Fatal("a stale failed stop was kept")
	}
}
