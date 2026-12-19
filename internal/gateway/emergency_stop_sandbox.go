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
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// Emergency Stop Layer 3 (sandboxes, OpenShell and Box).
//
// The ladder step at which the sandbox layer acts:
//
//   - deny: nothing here. The hooks, proxy, ACP and inspect gates (Layer 1)
//     already refuse every action a sandboxed agent asks for.
//   - halt (and an unreadable state, which fails closed): new sandbox
//     starts are refused (resolve, bind, restart; the per-user manager and
//     the Box router), relayed calls of a covered registration are refused
//     with ReasonEmergencyStop (410), and policy/current answers Suspended:
//     the daemon suspends the sandbox's egress credential and closes its
//     open tunnels at once. It is reversible: on release the egress comes
//     back and the sandbox may start again.
//   - contain, terminate: as halt, and the sandbox is stopped as well
//     (Suspended.Stop): its network rules are withdrawn and it is stopped
//     as for a security alarm, its workspace kept for `sandbox pull`.
//
// The state lives in the Emergency Stop snapshot, never in a sandbox
// registration: a release clears every suspension without touching the
// registration store (never sandboxreg Revoke, which retires the ids for
// good). Disengaged, every check is one atomic load of a nil snapshot.
const (
	sandboxEmergencyMinMode  = emergencystop.ModeHalt
	sandboxEmergencyStopMode = emergencystop.ModeContain
)

// sandboxEmergencyCovers reports a decision the sandbox layer enforces: a
// matching directive at sandboxEmergencyMinMode or above, or the
// fail-closed state of an unreadable store.
func sandboxEmergencyCovers(dec emergencystop.Decision) bool {
	if !dec.Matched {
		return false
	}
	return dec.Invalid || emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(sandboxEmergencyMinMode)
}

// sandboxEmergencyStops reports a covering decision that also stops the
// sandbox (contain, terminate). The fail-closed state suspends, it does not
// stop: an unreadable file must not end people's sessions on its own.
func sandboxEmergencyStops(dec emergencystop.Decision) bool {
	return sandboxEmergencyCovers(dec) && !dec.Invalid &&
		emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(sandboxEmergencyStopMode)
}

// sandboxEmergencyLayerOn reports emergency_stop.layers.sandbox other than
// off.
func sandboxEmergencyLayerOn(cfg *config.Config) bool {
	return cfg == nil || cfg.EmergencyStop.EffectiveSandboxLayer() != config.EmergencyStopLayerOff
}

// sandboxEmergencyWhy is the directive reason a sandbox sentence quotes
// (sandboxapi.EmergencyStopMessage), never empty for a covering decision.
func sandboxEmergencyWhy(dec emergencystop.Decision) string {
	if why := strings.TrimSpace(dec.Reason); why != "" {
		return why
	}
	if dec.DirectiveID != "" {
		return "directive " + dec.DirectiveID
	}
	return "Emergency Stop directive"
}

// sandboxEmergencyModeLabel is the mode a suspension names: the ladder step,
// or "invalid" for the fail-closed state.
func sandboxEmergencyModeLabel(dec emergencystop.Decision) string {
	if dec.Invalid {
		return "invalid"
	}
	return string(dec.Mode)
}

// sandboxEmergencySubject is what a managed sandbox route knows of the
// caller: the kernel-verified peer, the registration's connector, profile,
// id and sandbox name.
type sandboxEmergencySubject struct {
	uid          int
	user         string
	connector    string
	profile      string
	registration string
	sandbox      string
}

// sandboxEmergencySubjectOf is the subject of registration reg.
func sandboxEmergencySubjectOf(reg sandboxreg.Registration) sandboxEmergencySubject {
	return sandboxEmergencySubject{uid: reg.UID, user: reg.UserName, connector: reg.Connector, profile: reg.Profile,
		registration: reg.ID, sandbox: reg.SandboxName}
}

// sandboxEmergencyDecision evaluates the live Emergency Stop snapshot for a
// managed sandbox route and reports whether the sandbox layer covers it.
// The user facts are the registration's (or the peer's for a resolve),
// which the kernel verified; groups come from the route's verified subject
// and an unresolved one matches (fails closed). A directive scoped to
// sandboxes matches the registration id or the sandbox name.
func (a *APIServer) sandboxEmergencyDecision(ctx context.Context, cfg *config.Config, s sandboxEmergencySubject) (emergencystop.Decision, bool) {
	if a == nil || a.emergencyStop == nil || a.emergencyStop.Snapshot() == nil || !sandboxEmergencyLayerOn(cfg) {
		return emergencystop.Decision{}, false
	}
	req := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceSandbox, s.connector, nil, nil, nil, "", s.registration, false)
	if s.uid > 0 {
		uid := uint32(s.uid)
		req.UID, req.UnverifiedUser = &uid, false
	}
	if s.user != "" {
		req.Username = s.user
	}
	if s.profile != "" {
		req.Profile, req.ProfileUnresolved = s.profile, false
	}
	dec := a.evaluateEmergencyStop(ctx, req)
	if !dec.Matched && s.sandbox != "" && s.sandbox != s.registration {
		req.SandboxID = s.sandbox
		dec = a.evaluateEmergencyStop(ctx, req)
	}
	return dec, sandboxEmergencyCovers(dec)
}

// sandboxSuspendedPolicy is CurrentPolicy.Suspended for a covering decision.
func sandboxSuspendedPolicy(dec emergencystop.Decision) *sandboxrelay.SuspendedPolicy {
	return &sandboxrelay.SuspendedPolicy{
		Reason:      sandboxrelay.ReasonEmergencyStop,
		Message:     sandboxapi.DisplayText(sandboxEmergencyWhy(dec)),
		DirectiveID: dec.DirectiveID,
		Mode:        sandboxEmergencyModeLabel(dec),
		Stop:        sandboxEmergencyStops(dec),
	}
}

// sandboxSuspendedGeneration is the view generation (sandboxViewGeneration)
// of a suspended registration: it differs from the one without the
// suspension, and from that of another directive or mode, so a daemon that
// sees it on a relayed answer polls policy/current at once
// (observeGeneration -> askPoll) instead of at its next minute's poll, and
// sees it move back on release. The daemon compares it for equality only.
func sandboxSuspendedGeneration(gen uint64, s *sandboxrelay.SuspendedPolicy) uint64 {
	if s == nil {
		return gen
	}
	sum := sha256.New()
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], gen)
	sum.Write(raw[:])
	for _, part := range []string{"emergency-stop", s.DirectiveID, s.Mode, strconv.FormatBool(s.Stop)} {
		sum.Write([]byte(part))
		sum.Write([]byte{0})
	}
	out := binary.BigEndian.Uint64(sum.Sum(nil)[:8]) >> 1
	if out == 0 || out == gen {
		out = (gen ^ 1) | 1
	}
	return out
}

// refuseSandboxEmergency answers a managed sandbox route Emergency Stop
// covers: 410 ReasonEmergencyStop with the user sentence, recorded once a
// window per caller and directive in the audit log and counted for v8.
func (a *APIServer) refuseSandboxEmergency(ctx context.Context, w http.ResponseWriter, route string, s sandboxEmergencySubject, dec emergencystop.Decision) {
	a.emergencyStop.recordSandboxEnforcement(ctx, route, s.connector, strconv.Itoa(s.uid), "blocked", dec)
	writeSandboxReason(w, sandboxrelay.ReasonEmergencyStop, sandboxapi.EmergencyStopMessage(sandboxEmergencyWhy(dec)))
}

// recordSandboxEnforcement writes one sandbox-layer enforcement of the
// Emergency Stop to audit.db (coalesced per caller, connector and directive
// so a retrying daemon never floods the WAL) and counts it for v8. subject
// is a uid or "" (never a name).
func (r *EmergencyStopRuntime) recordSandboxEnforcement(ctx context.Context, route, connectorName, subject, outcome string, dec emergencystop.Decision) {
	if r == nil {
		return
	}
	r.emitEnforcementMetricV8(ctx, emergencystop.LayerSandbox, connectorName, dec.Mode, outcome, 1)
	if r.logger == nil {
		return
	}
	emit, suppressed := r.coalescer.allow(emergencyStopCoalesceKey{
		layer: emergencystop.LayerSandbox + ":" + route, connector: connectorName, directiveID: dec.DirectiveID, subject: subject,
	})
	if !emit {
		return
	}
	details := fmt.Sprintf("layer=%s route=%s outcome=%s mode=%s rule_id=%s directive_id=%s epoch=%d uid=%s suppressed=%d",
		emergencystop.LayerSandbox, route, outcome, sandboxEmergencyModeLabel(dec), emergencystop.RuleID, dec.DirectiveID, dec.Epoch, subject, suppressed)
	_ = r.logger.LogActionSeverityConnector(string(audit.ActionEmergencyStopEnforced), connectorName, details, "HIGH", connectorName)
}

// --- The per-user gateway's in-process sandboxes ---

// emergencyStopSandboxBridge connects the gateway's Emergency Stop runtime
// to the sandbox runtime it runs in process (the per-user gateway: its
// OpenShell manager and egress proxy). While attached it installs the
// manager's gate, so a covered sandbox never starts and its egress
// credential stays suspended across every credential sync, and on each
// change of the stop it suspends (and at contain or terminate stops) every
// covered sandbox and releases the ones a release uncovered. The zero
// value is ready; disengaged, nothing runs (no goroutine, no ticker).
type emergencyStopSandboxBridge struct {
	mu   sync.Mutex
	es   *EmergencyStopRuntime
	rt   *sandboxRuntime
	mgr  emergencySandboxManager
	cfg  func() *config.Config
	self emergencySandboxSelf
	// held is, per sandbox, the directive and mode it is suspended for.
	held map[string]string
	// running and again serialize the passes: a change during a pass runs
	// one more once it ends.
	running, again bool
	// expiry runs one more pass when the earliest --ttl of the stop runs
	// out, so the sandboxes it held get their egress back on time. It is
	// armed only while an active directive has an expiry: nil disengaged.
	expiry *time.Timer
	// now is the clock (nil: time.Now).
	now func() time.Time
}

// emergencySandboxManager is what a pass needs of the OpenShell manager.
type emergencySandboxManager interface {
	List(ctx context.Context) ([]sandboxapi.Sandbox, error)
	EmergencyHeld() []string
	ReleaseEgress(name string) bool
	EmergencySuspend(ctx context.Context, name, why string, stop bool) error
	RefreshPolicies()
}

// emergencyExpirySlack follows a directive's expiry second, so the pass the
// timer starts sees it expired.
const emergencyExpirySlack = 250 * time.Millisecond

// emergencySandboxSelf is the gateway's own account: on a per-user gateway
// every sandbox is its user's.
type emergencySandboxSelf struct {
	uid      *uint32
	sid      string
	username string
}

func currentEmergencySandboxSelf() emergencySandboxSelf {
	var self emergencySandboxSelf
	u, err := user.Current()
	if err != nil {
		if runtime.GOOS != "windows" {
			uid := uint32(os.Getuid())
			self.uid = &uid
		}
		return self
	}
	self.username = u.Username
	if runtime.GOOS == "windows" {
		self.sid = u.Uid
	} else if parsed, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
		uid := uint32(parsed)
		self.uid = &uid
	}
	return self
}

// attach binds the bridge to rt for as long as rt runs and returns the
// detach. A stop engaged now is put in force once the manager lists its
// sandboxes; the gate holds meanwhile.
func (b *emergencyStopSandboxBridge) attach(es *EmergencyStopRuntime, rt *sandboxRuntime, cfg func() *config.Config) func() {
	if b == nil || es == nil || rt == nil || rt.manager == nil {
		return func() {}
	}
	b.mu.Lock()
	b.es, b.rt, b.mgr, b.cfg = es, rt, rt.manager, cfg
	b.self = currentEmergencySandboxSelf()
	b.held = map[string]string{}
	b.mu.Unlock()
	rt.manager.SetEmergencyGate(b.gate)
	if es.Snapshot() != nil {
		b.kick()
	}
	return func() {
		rt.manager.SetEmergencyGate(nil)
		b.mu.Lock()
		if b.rt == rt {
			b.rt, b.mgr = nil, nil
			b.held = nil
			b.stopExpiryLocked()
		}
		b.mu.Unlock()
	}
}

func (b *emergencyStopSandboxBridge) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

// stopExpiryLocked cancels the expiry timer. Callers hold b.mu.
func (b *emergencyStopSandboxBridge) stopExpiryLocked() {
	if b.expiry != nil {
		b.expiry.Stop()
		b.expiry = nil
	}
}

// armExpiryLocked replaces the expiry timer with one for the earliest
// expiry of snap's active directives, or none: disengaged, or with no
// --ttl, no timer exists. Callers hold b.mu.
func (b *emergencyStopSandboxBridge) armExpiryLocked(snap *emergencystop.Snapshot) {
	b.stopExpiryLocked()
	if b.rt == nil || snap == nil {
		return
	}
	now := b.clock()
	next, ok := snap.NextExpiry(now)
	if !ok {
		return
	}
	b.expiry = time.AfterFunc(next.Sub(now)+emergencyExpirySlack, b.kick)
}

// onChange is the EmergencyStopRuntime.OnChange callback. It never blocks
// the reload: the pass runs on its own goroutine.
func (b *emergencyStopSandboxBridge) onChange(*emergencystop.Snapshot) {
	if b == nil {
		return
	}
	b.mu.Lock()
	var snap *emergencystop.Snapshot
	if b.es != nil {
		snap = b.es.Snapshot()
	}
	b.armExpiryLocked(snap)
	idle := b.rt == nil || (snap == nil && len(b.held) == 0)
	b.mu.Unlock()
	if idle {
		return
	}
	b.kick()
}

func (b *emergencyStopSandboxBridge) kick() {
	b.mu.Lock()
	if b.running {
		b.again = true
		b.mu.Unlock()
		return
	}
	b.running = true
	b.mu.Unlock()
	go func() {
		for {
			b.apply()
			b.mu.Lock()
			if !b.again {
				b.running = false
				b.mu.Unlock()
				return
			}
			b.again = false
			b.mu.Unlock()
		}
	}()
}

// decide is the stop's decision for the sandbox name of harness.
func (b *emergencyStopSandboxBridge) decide(name, harnessName string) (emergencystop.Decision, bool) {
	b.mu.Lock()
	es, cfgFn, self := b.es, b.cfg, b.self
	b.mu.Unlock()
	if es == nil || es.Snapshot() == nil {
		return emergencystop.Decision{}, false
	}
	if cfgFn != nil && !sandboxEmergencyLayerOn(cfgFn()) {
		return emergencystop.Decision{}, false
	}
	dec := es.Evaluate(emergencystop.RequestContext{
		Surface: emergencystop.SurfaceSandbox, Connector: harnessName, SandboxID: name,
		UID: self.uid, SID: self.sid, Username: self.username,
		// A per-user gateway resolves no directory groups or profile for a
		// sandbox: a directive scoped to them covers it (fail closed).
		GroupsUnresolved: true, ProfileUnresolved: true,
	})
	return dec, sandboxEmergencyCovers(dec)
}

// gate is the manager's EmergencyGate.
func (b *emergencyStopSandboxBridge) gate(name, harnessName string) string {
	dec, covered := b.decide(name, harnessName)
	if !covered {
		return ""
	}
	return sandboxEmergencyWhy(dec)
}

// emergencyBridgeTimeout bounds one pass (a MicroVM's synced stop included).
const emergencyBridgeTimeout = 5 * time.Minute

// apply is one pass: every sandbox the stop covers is suspended (and
// stopped when the decision says so), and every one a release uncovered
// gets its egress back.
func (b *emergencyStopSandboxBridge) apply() {
	b.mu.Lock()
	rt, es, mgr, cfgFn := b.rt, b.es, b.mgr, b.cfg
	var snap *emergencystop.Snapshot
	if es != nil {
		snap = es.Snapshot()
	}
	// The pass re-arms the expiry timer, which also follows a pass the
	// timer itself started (the next --ttl in line).
	b.armExpiryLocked(snap)
	b.mu.Unlock()
	if rt == nil || mgr == nil || es == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), emergencyBridgeTimeout)
	defer cancel()
	layerOff := cfgFn != nil && !sandboxEmergencyLayerOn(cfgFn())
	if snap == nil || !snap.HasActiveAt(b.clock()) || layerOff {
		// Fully released (or every directive expired): every hold is lifted
		// before anything else, so a manager that cannot list its
		// sandboxes now never strands one without egress, and every
		// sandbox's credential is synced again.
		defer mgr.RefreshPolicies()
		for _, name := range mgr.EmergencyHeld() {
			if mgr.ReleaseEgress(name) {
				es.recordSandboxEnforcement(ctx, "release", "", "", "resumed", emergencystop.Decision{})
				fmt.Fprintf(os.Stderr, "[emergency-stop] sandbox layer: released sandbox %s\n", name)
			}
		}
		b.mu.Lock()
		if b.held != nil {
			b.held = map[string]string{}
		}
		b.mu.Unlock()
		return
	}
	list, err := mgr.List(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] sandbox layer: list sandboxes: %v\n", err)
		// Re-arm a short retry timer so a transient List error during a
		// partial release or expiry never strands held sandboxes.
		b.mu.Lock()
		if b.rt != nil && b.es != nil {
			b.stopExpiryLocked()
			b.expiry = time.AfterFunc(5*time.Second, b.kick)
		}
		b.mu.Unlock()
		return
	}
	seen := make(map[string]bool, len(list))
	for _, sb := range list {
		seen[sb.Name] = true
		dec, covered := b.decide(sb.Name, sb.Harness)
		b.mu.Lock()
		prev := b.held[sb.Name]
		b.mu.Unlock()
		if !covered {
			if prev != "" {
				mgr.ReleaseEgress(sb.Name)
				b.setHeld(sb.Name, "")
				es.recordSandboxEnforcement(ctx, "release", sb.Harness, "", "resumed", dec)
				fmt.Fprintf(os.Stderr, "[emergency-stop] sandbox layer: released sandbox %s\n", sb.Name)
			}
			continue
		}
		key := dec.DirectiveID + "/" + sandboxEmergencyModeLabel(dec)
		stop := sandboxEmergencyStops(dec) && sandboxMayRun(sb.Phase)
		if prev == key && !stop {
			continue
		}
		err := mgr.EmergencySuspend(ctx, sb.Name, sandboxEmergencyWhy(dec), stop)
		b.setHeld(sb.Name, key)
		outcome := "blocked"
		switch {
		case err != nil:
			outcome = "failed"
			fmt.Fprintf(os.Stderr, "[emergency-stop] sandbox layer: sandbox %s: %v\n", sb.Name, err)
		case stop:
			outcome = "terminated"
		}
		es.recordSandboxEnforcement(ctx, "suspend", sb.Harness, "", outcome, dec)
	}
	b.mu.Lock()
	for name := range b.held {
		if !seen[name] {
			delete(b.held, name)
		}
	}
	b.mu.Unlock()
}

func (b *emergencyStopSandboxBridge) setHeld(name, key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held == nil {
		return
	}
	if key == "" {
		delete(b.held, name)
		return
	}
	b.held[name] = key
}
