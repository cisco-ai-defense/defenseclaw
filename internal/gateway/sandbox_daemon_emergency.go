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

package gateway

import (
	"context"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// The managed daemon's side of the Emergency Stop sandbox layer
// (sandboxrelay.DaemonContract 3). The managed gateway answers a covered
// registration's policy/current with CurrentPolicy.Suspended; the daemon
// then, in order: suspends the sandbox's egress credential and closes its
// open tunnels (manager.HoldEgress, at once, inside the answer's turn),
// refuses every new run of it (the manager's gate), and with Suspended.Stop
// withdraws its network and stops it on the poll (manager.EmergencySuspend).
// An answer without Suspended releases it: the egress comes back, and the
// sandbox may start again. The suspension is held in memory only: a
// restarted daemon learns it again from its start-up confirmation, under
// the closed floor until then.

// suspensionWhy is the directive reason a suspension's sentences quote.
func suspensionWhy(s *sandboxrelay.SuspendedPolicy) string {
	if s == nil {
		return ""
	}
	if why := strings.TrimSpace(s.Message); why != "" {
		return why
	}
	if s.DirectiveID != "" {
		return "directive " + s.DirectiveID
	}
	return "Emergency Stop directive"
}

// emergencyGate is the daemon manager's EmergencyGate: the suspension the
// managed gateway answered for the sandbox's registration.
func (d *SandboxDaemon) emergencyGate(name, _ string) string {
	if name == "" {
		return ""
	}
	r, ok := d.regs.get(name)
	if !ok || r.Revoked || r.Suspended == nil {
		return ""
	}
	return suspensionWhy(r.Suspended)
}

// applySuspension records the suspension an answer to registration r's
// policy request numbered seq carries (nil: none) and puts a change in force:
// a new suspension holds the sandbox's egress at once (its open tunnels
// close) and asks for a poll, which stops the sandbox when the suspension
// says so; one that cleared gives the egress back. An answer older than one
// applied before changes nothing. It reports whether the suspension
// engaged or released.
func (d *SandboxDaemon) applySuspension(r daemonRegistration, seq uint64, s *sandboxrelay.SuspendedPolicy) (engaged, released bool) {
	prev, changed := d.regs.setSuspendedOrdered(r, seq, s)
	if !changed {
		return false, false
	}
	mgr := d.rt != nil && d.rt.manager != nil
	if s != nil {
		if prev == nil {
			d.logf("sandbox %s: Emergency Stop suspends its registration (directive %s, mode %s): its web egress is cut", r.Sandbox, s.DirectiveID, s.Mode)
		}
		if mgr {
			d.rt.manager.HoldEgress(r.Sandbox, suspensionWhy(s))
		}
		if s.Stop {
			d.askPoll()
		}
		return true, false
	}
	d.logf("sandbox %s: Emergency Stop released its registration; its web egress follows its policy again", r.Sandbox)
	if mgr {
		d.rt.manager.ReleaseEgress(r.Sandbox)
	}
	return false, true
}

// emergencyStopSuspended stops the sandbox of a registration whose
// suspension says so (Suspended.Stop: contain, terminate). A stop that
// fails is tried again on the next poll, which finds it suspended and
// running again.
func (d *SandboxDaemon) emergencyStopSuspended(ctx context.Context, r daemonRegistration, s *sandboxrelay.SuspendedPolicy) {
	if d.rt == nil || d.rt.manager == nil || s == nil || !s.Stop {
		return
	}
	if err := d.rt.manager.EmergencySuspend(ctx, r.Sandbox, suspensionWhy(s), true); err != nil {
		d.logf("stop %s for Emergency Stop: %v", r.Sandbox, err)
		return
	}
	d.logf("stopped %s for Emergency Stop (directive %s)", r.Sandbox, s.DirectiveID)
}

// sandboxEgressEmergency is the refusal of a connection of a suspended
// sandbox, should one reach the egress proxy's confirmation (its credential
// is suspended already).
func sandboxEgressEmergency(s *sandboxrelay.SuspendedPolicy) *egress.Decision {
	return &egress.Decision{Category: egress.CategoryEgressOff, Source: egress.SourceAdmin,
		Reason: sandboxapi.EmergencyStopMessage(suspensionWhy(s))}
}

// holdGoneEgress cuts the egress of the sandbox of registration r, which
// the managed gateway just ended, at once: its credential is suspended and
// its open tunnels close, before the poll marks the registration revoked
// and stops the sandbox, so a stop that fails or waits never leaves a
// tunnel of a sandbox the organization no longer covers open. A start that
// replaced r meanwhile is left alone.
func (d *SandboxDaemon) holdGoneEgress(r daemonRegistration) {
	if d.rt == nil || d.rt.manager == nil {
		return
	}
	if cur, ok := d.regs.get(r.Sandbox); !ok || cur.ID != r.ID {
		return
	}
	d.rt.manager.HoldEgress(r.Sandbox, sandboxEgressNotCovered)
}

// retryFailedStops stops again the sandboxes of revoked registrations whose
// stop failed (stopRevoked recorded them): before, a stop cut short left a
// revoked registration's sandbox running, which no poll stopped again. It
// runs on the poll, after the newly revoked ones.
// A sandbox listed as not running any more (stopped, deleted) is dropped.
func (d *SandboxDaemon) retryFailedStops(ctx context.Context, pending map[string]string) {
	if len(pending) == 0 {
		return
	}
	phases, listed := d.sandboxPhases(ctx)
	for name, id := range pending {
		r, ok := d.regs.get(name)
		if !ok || r.ID != id || !r.Revoked || (listed && !sandboxMayRun(phases[name])) {
			d.failedStops.Delete(name)
			continue
		}
		d.stopRevoked(ctx, r)
	}
}

// pendingFailedStops is a copy of the stops to try again.
func (d *SandboxDaemon) pendingFailedStops() map[string]string {
	out := map[string]string{}
	d.failedStops.Range(func(k, v any) bool {
		out[k.(string)] = v.(string)
		return true
	})
	return out
}

// setSuspendedOrdered records suspension s on registration reg of its
// sandbox's name for the answer to request seq: nothing for a registration
// the name no longer holds or an answer older than one applied after it
// (applyOrdered records the order). It returns the suspension before and
// whether it changed.
func (r *daemonRegistrations) setSuspendedOrdered(reg daemonRegistration, seq uint64, s *sandboxrelay.SuspendedPolicy) (*sandboxrelay.SuspendedPolicy, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.byName[reg.Sandbox]
	if !ok || cur.ID != reg.ID || (seq != 0 && seq < r.applied[reg.ID]) {
		return nil, false
	}
	prev := cur.Suspended
	if (prev == nil && s == nil) || (prev != nil && s != nil && *prev == *s) {
		return prev, false
	}
	if s == nil {
		cur.Suspended = nil
	} else {
		c := *s
		cur.Suspended = &c
	}
	r.byName[reg.Sandbox] = cur
	// A change: the next adoption re-resolves the sandbox's policy, whose
	// credential sync then reads the manager's gate.
	r.changes.Add(1)
	return prev, true
}
