// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package manager

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The Emergency Stop sandbox layer (Layer 3). Two things hold a sandbox:
//
//   - The gate (SetEmergencyGate) says, for a sandbox name, whether an
//     Emergency Stop directive covers it now. It refuses every new run
//     (lockRun: Create and Start) and keeps the egress credential
//     suspended whenever it is synced (syncCredential), so a policy
//     refresh, an adoption or a start can never revive a covered sandbox.
//     A per-user gateway's gate reads the live directive snapshot; a
//     managed daemon's reads CurrentPolicy.Suspended of the registration.
//   - A hold (HoldEgress, EmergencySuspend) is the same suspension set on
//     one sandbox by the caller: the managed daemon's answer that ended a
//     registration ("gone") or suspended it. A HoldEgress hold is cleared by
//     ReleaseEgress only; an EmergencySuspend hold also by a start the gate
//     no longer covers (releaseStaleEmergencyHold).
//
// Neither costs anything while nothing is engaged: a nil gate is one
// atomic load, and a box without a hold one string compare.

// EmergencyGate reports why Emergency Stop covers the sandbox name of
// harness (its connector) now, "" when it does not. name is "" for a create
// that has not drawn its name yet. It must be cheap and must not call back
// into the Manager.
type EmergencyGate func(name, harness string) string

// SetEmergencyGate installs (nil removes) the Emergency Stop gate.
func (m *Manager) SetEmergencyGate(g EmergencyGate) {
	if g == nil {
		m.emergencyGate.Store(nil)
		return
	}
	m.emergencyGate.Store(&g)
}

// emergencyGateFor is the gate's reason for sandbox name of harness, ""
// without a gate.
func (m *Manager) emergencyGateFor(name, harness string) string {
	g := m.emergencyGate.Load()
	if g == nil || *g == nil {
		return ""
	}
	return (*g)(name, harness)
}

// emergencyHoldOf is why b's egress stays suspended: its own hold, else the
// gate's reason for its name. Callers must not hold m.mu.
func (m *Manager) emergencyHoldOf(b *liveSandbox) string {
	m.mu.Lock()
	hold, name, harness := b.egressHold, b.rec.Name, b.rec.Harness
	m.mu.Unlock()
	if hold != "" {
		return hold
	}
	return m.emergencyGateFor(name, harness)
}

// emergencyRunRefusal refuses a new run of sandbox name of harness (a
// create or a start) while the gate covers it: HTTP 410 with
// ReasonEmergencyStop.
func (m *Manager) emergencyRunRefusal(name, harness string) error {
	if why := m.emergencyGateFor(name, harness); why != "" {
		return sandboxapi.EmergencyStopRefusal(why)
	}
	return nil
}

// emergencyEgressDecision is the egress proxy's refusal of a suspended
// sandbox: all web egress off, by the organization, with the reason.
func emergencyEgressDecision(why string) egress.Decision {
	return egress.Decision{Category: egress.CategoryEgressOff, Source: egress.SourceAdmin,
		Reason: truncate(sandboxapi.EmergencyStopMessage(why), 512)}
}

// suspendEmergencyEgress suspends b's egress proxy credential with why and
// closes the tunnels it has open now (egress.Proxy.Recheck): a sandbox the
// layer covers loses its web egress at once, not at its next connection.
// A credential that cannot be suspended is revoked.
func (m *Manager) suspendEmergencyEgress(b *liveSandbox, why string) {
	m.mu.Lock()
	cred, rec := b.cred, b.rec
	m.mu.Unlock()
	if rec.BindingID == "" {
		return
	}
	pr := m.principal(rec.BindingID, scopeID(rec.ID, rec.Name), rec.Name, nil, nil)
	if cred.Username == "" || m.creds.Suspend(cred, pr, emergencyEgressDecision(why)) != nil {
		m.creds.Revoke(rec.BindingID)
	}
	m.recheckEgress(rec.BindingID)
	m.noteEgressOff(b, sandboxapi.EmergencyStopMessage(why))
}

// HoldEgress suspends the egress of sandbox name with why until
// ReleaseEgress: its credential is suspended and its open tunnels close now,
// and no credential sync registers it again meanwhile. It reports whether
// the sandbox is known. A managed daemon holds the egress of a sandbox
// whose registration the managed gateway ended, which it then stops, so a
// stop that fails or waits never leaves a tunnel open.
func (m *Manager) HoldEgress(name, why string) bool {
	return m.holdEgress(name, why, false)
}

// holdEgress sets the hold of sandbox name. emergency marks an Emergency
// Stop's own hold (EmergencySuspend); it never downgrades a HoldEgress hold
// already in place, which a stale-hold clearing must not lift.
func (m *Manager) holdEgress(name, why string, emergency bool) bool {
	if why == "" {
		return false
	}
	m.mu.Lock()
	b, ok := m.boxes[name]
	if ok && !b.deleted {
		b.egressHoldEmergency = emergency && (b.egressHold == "" || b.egressHoldEmergency)
		b.egressHold = why
	}
	m.mu.Unlock()
	if !ok || b.deleted {
		return false
	}
	m.suspendEmergencyEgress(b, why)
	return true
}

// releaseStaleEmergencyHold clears b's Emergency Stop hold when the gate no
// longer covers it (a --ttl that ran out, a release whose pass could not
// reach this sandbox): a start then syncs its credential under its policy
// instead of keeping it suspended until a later ReleaseEgress. A HoldEgress
// hold is left alone. Callers must not hold m.mu.
func (m *Manager) releaseStaleEmergencyHold(b *liveSandbox) {
	m.mu.Lock()
	emergency, name, harness := b.egressHoldEmergency && b.egressHold != "", b.rec.Name, b.rec.Harness
	m.mu.Unlock()
	if !emergency || m.emergencyGateFor(name, harness) != "" {
		return
	}
	m.mu.Lock()
	if b.egressHoldEmergency {
		b.egressHold, b.egressHoldEmergency = "", false
	}
	m.mu.Unlock()
}

// ReleaseEgress lifts the hold HoldEgress or EmergencySuspend set on
// sandbox name and, while it runs, syncs its egress credential again with
// the policy it resolves to now: a running sandbox the gate no longer
// covers gets its web egress back at once, a stopped one at its next start.
// It reports whether a hold was lifted.
func (m *Manager) ReleaseEgress(name string) bool {
	m.mu.Lock()
	b, ok := m.boxes[name]
	held := ok && !b.deleted && b.egressHold != ""
	var phase audit.SandboxPhase
	if held {
		b.egressHold, b.egressHoldEmergency = "", false
		phase = b.phase
	}
	m.mu.Unlock()
	if !held {
		return false
	}
	m.feed.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: name, Source: sandboxapi.SourceProxy,
		Reason: sandboxapi.ReasonEmergencyStop, Message: "Emergency Stop was released for sandbox " + name + "; it may run again, under its policy"})
	if !emergencyStoppable(phase) {
		// Stopped: its next start syncs the credential (and restores the
		// network an emergency stop withdrew).
		return true
	}
	eff, err := m.resolveBox(b)
	if err != nil {
		// resolveBox suspended the credential (policyUnresolved).
		return true
	}
	m.syncCredential(b, eff)
	return true
}

// EmergencySuspend is the Emergency Stop of sandbox name, in order: its
// egress credential is suspended and its open tunnels close (HoldEgress),
// then, with stop, the network rules and providers DefenseClaw added are
// withdrawn while no other operation holds the sandbox (closeNetworkLocked;
// the next start restores them), and the sandbox is stopped as for a
// security alarm (WithEmergencyStop: its workspace is kept for `sandbox
// pull`, and a MicroVM whose disk cannot be synced is contained instead).
// The hold stays until ReleaseEgress. It returns the stop's error; a
// sandbox that is not running is left as it is.
func (m *Manager) EmergencySuspend(ctx context.Context, name, why string, stop bool) error {
	if !m.holdEgress(name, why, true) {
		return sandboxapi.Errorf(sandboxapi.CodeNotFound, "no DefenseClaw sandbox named %s", name)
	}
	m.mu.Lock()
	b := m.boxes[name]
	var phase audit.SandboxPhase
	if b != nil {
		phase = b.phase
	}
	m.mu.Unlock()
	m.feed.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: name, Source: sandboxapi.SourceProxy,
		Severity: "HIGH", Reason: sandboxapi.ReasonEmergencyStop, Message: truncate("✗ "+name+": "+sandboxapi.EmergencyStopMessage(why), 512)})
	if !stop || b == nil || !emergencyStoppable(phase) {
		return nil
	}
	// The withdrawal needs the sandbox's operation lock; one under way
	// (a start, a stop) is not waited for: the stop below takes the lock
	// in its turn, and the credential is suspended already.
	if phase == audit.SandboxPhaseReady && b.op.TryLock() {
		m.mu.Lock()
		legacy := b.rec.OldSupervisorNetworkClosed
		m.mu.Unlock()
		if err := m.closeNetworkLocked(ctx, b); err == nil && !legacy {
			m.mu.Lock()
			b.emergencyNetworkClosed = true
			m.mu.Unlock()
		}
		b.op.Unlock()
	}
	if _, err := m.Stop(WithEmergencyStop(ctx, "Emergency Stop: "+why), name); err != nil {
		m.logf("emergency stop of sandbox %s: %v", name, err)
		return err
	}
	m.logf("stopped sandbox %s for Emergency Stop", name)
	return nil
}

// emergencyNetworkEgressOff is the proxy's refusal of a sandbox whose
// network an Emergency Stop withdrew before it stopped it, until its next
// start restores the network.
const emergencyNetworkEgressOff = "an Emergency Stop withdrew the network DefenseClaw gave this sandbox and stopped it; " +
	"its next start restores the network"

// emergencyStoppable reports a phase a sandbox may run in, which an
// Emergency Stop stops.
func emergencyStoppable(phase audit.SandboxPhase) bool {
	switch phase {
	case audit.SandboxPhaseProvisioning, audit.SandboxPhaseStarting, audit.SandboxPhaseReady, audit.SandboxPhaseUnknown:
		return true
	}
	return false
}

// EmergencyHeld lists the sandboxes whose egress a hold suspends now.
func (m *Manager) EmergencyHeld() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for name, b := range m.boxes {
		if !b.deleted && b.egressHold != "" {
			out = append(out, name)
		}
	}
	return out
}
