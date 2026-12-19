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
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/contain"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

const (
	esContainTestOwnUID   = uint32(4242)
	esContainTestOtherUID = uint32(4343)
)

// esContainTestHost is a fake process table and signaler: one agent of the
// gateway's own account (pid 70001) and one of another account (pid 70002).
type esContainTestHost struct {
	mu     sync.Mutex
	procs  []contain.Proc
	frozen map[int]bool
	ops    []string
}

func newESContainTestHost() *esContainTestHost {
	agent := func(pid int, uid uint32) contain.Proc {
		u := uid
		return contain.Proc{
			PID: pid, PPID: 1, Name: "claude", Exe: "/usr/local/bin/claude", Cmdline: "claude",
			UID: &u, StartIdentity: strconv.Itoa(pid * 10),
		}
	}
	return &esContainTestHost{
		procs:  []contain.Proc{agent(70001, esContainTestOwnUID), agent(70002, esContainTestOtherUID)},
		frozen: map[int]bool{},
	}
}

func (h *esContainTestHost) list() ([]contain.Proc, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]contain.Proc(nil), h.procs...), nil
}

func (h *esContainTestHost) Signal(id contain.Identity, op contain.Op) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.procs {
		if p.PID != id.PID {
			continue
		}
		if p.StartIdentity != id.StartIdentity {
			return contain.ErrIdentityMismatch
		}
		h.ops = append(h.ops, op.String()+":"+strconv.Itoa(id.PID))
		switch op {
		case contain.OpFreeze:
			h.frozen[id.PID] = true
		case contain.OpResume:
			delete(h.frozen, id.PID)
		}
		return nil
	}
	return contain.ErrGone
}

func (h *esContainTestHost) Alive(contain.Identity) bool { return true }
func (h *esContainTestHost) FreezeIsIdempotent() bool    { return true }

func (h *esContainTestHost) isFrozen(pid int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.frozen[pid]
}

func (h *esContainTestHost) signaled(pid int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	suffix := ":" + strconv.Itoa(pid)
	for _, op := range h.ops {
		if len(op) > len(suffix) && op[len(op)-len(suffix):] == suffix {
			return true
		}
	}
	return false
}

func withESContainTestSeams(t *testing.T, h *esContainTestHost) {
	t.Helper()
	prevLister, prevSignaler, prevOwner, prevFacts, prevLog := esContainLister, esContainSignaler, esContainOwner, esContainFacts, esContainLog
	t.Cleanup(func() {
		esContainLister, esContainSignaler, esContainOwner, esContainFacts, esContainLog = prevLister, prevSignaler, prevOwner, prevFacts, prevLog
	})
	esContainLister = func() contain.Lister { return h.list }
	esContainSignaler = func() contain.Signaler { return h }
	esContainOwner = func() (*uint32, string) {
		uid := esContainTestOwnUID
		return &uid, ""
	}
	esContainFacts = func() func(contain.Identity, string) contain.SubjectFacts { return nil }
	esContainLog = io.Discard
}

func newESContainTestRuntime(t *testing.T, cfg *config.Config) *EmergencyStopRuntime {
	t.Helper()
	dir := t.TempDir()
	cfg.DataDir = dir
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(dir)})
	rt := NewEmergencyStopRuntime(store, nil, NewSidecarHealth(), func() *config.Config { return cfg }, nil)
	t.Cleanup(rt.Stop)
	return rt
}

func waitESContain(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Nothing is wired on a managed or Secure Client host or with
// emergency_stop.layers.process off: the OSS gateway adds no cost there.
func TestOSSEmergencyStopContainOnlyOnOSSWithProcessLayerOn(t *testing.T) {
	withESContainTestSeams(t, newESContainTestHost())
	oss := config.DefaultConfig()
	rt := newESContainTestRuntime(t, oss)
	if c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return oss }); c == nil {
		t.Fatal("an OSS gateway with layers.process auto must wire the process layer")
	} else {
		c.Stop()
	}

	off := config.DefaultConfig()
	off.EmergencyStop.Layers.Process = config.EmergencyStopLayerOff
	if c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return off }); c != nil {
		t.Fatal("layers.process off must wire nothing")
	}
	managedCfg := config.DefaultConfig()
	managedCfg.DeploymentMode = "managed_enterprise"
	if c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return managedCfg }); c != nil {
		t.Fatal("a managed gateway must leave Layer 4 to the hook guardian")
	}
	if c := newOSSEmergencyStopContain(context.Background(), nil, func() *config.Config { return oss }); c != nil {
		t.Fatal("no runtime must wire nothing")
	}
	var nilContain *ossEmergencyStopContain
	nilContain.onChange(nil)
	nilContain.Kick()
	nilContain.Stop()
}

// While nothing is engaged or recorded, the process layer holds no timer
// and starts no goroutine.
func TestOSSEmergencyStopContainIdleCostsNothing(t *testing.T) {
	withESContainTestSeams(t, newESContainTestHost())
	cfg := config.DefaultConfig()
	rt := newESContainTestRuntime(t, cfg)
	before := runtime.NumGoroutine()
	c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return cfg })
	if c == nil {
		t.Fatal("not wired")
	}
	defer c.Stop()
	rt.OnChange(c.onChange)
	c.onChange(rt.Snapshot())
	rt.Reload(context.Background(), "test")
	c.Kick()
	time.Sleep(20 * time.Millisecond)
	if c.isRunning() || c.g.Armed() {
		t.Fatal("a disengaged process layer must hold no timer and run no loop")
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("a disengaged process layer started goroutines: before=%d after=%d", before, after)
	}
}

// engage --mode contain --ttl on an OSS install: the gateway freezes its
// own account's agent (never another user's), keeps it contained, thaws it
// when the TTL expires with no CLI running, and then goes idle again.
func TestOSSEmergencyStopContainEngagesAndThawsOnTTLExpiry(t *testing.T) {
	h := newESContainTestHost()
	withESContainTestSeams(t, h)
	cfg := config.DefaultConfig()
	rt := newESContainTestRuntime(t, cfg)
	c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return cfg })
	if c == nil {
		t.Fatal("not wired")
	}
	defer c.Stop()
	rt.OnChange(c.onChange)
	c.onChange(rt.Snapshot())

	engageTestStop(t, rt, &emergencystop.Directive{
		Schema:     emergencystop.DirectiveSchema,
		ID:         "es-oss-contain-ttl",
		Issuer:     emergencystop.LocalAdminIssuer,
		Seq:        1,
		Action:     emergencystop.ActionEngage,
		Mode:       emergencystop.ModeContain,
		Scope:      emergencystop.Scope{All: true},
		TTLSeconds: 2,
		Reason:     "contain with a short TTL",
	})
	waitESContain(t, "the own agent to be frozen", 5*time.Second, func() bool { return h.isFrozen(70001) })
	if !c.isRunning() {
		t.Fatal("an engaged contain must keep the loop running")
	}
	if h.signaled(70002) {
		t.Fatal("the OSS gateway signaled another account's agent")
	}

	waitESContain(t, "the TTL expiry to thaw the agent", 10*time.Second, func() bool { return !h.isFrozen(70001) })
	waitESContain(t, "the loop to exit after the thaw", 5*time.Second, func() bool { return !c.isRunning() })
	if c.g.Armed() {
		t.Fatal("after the thaw the process layer must hold no timer")
	}
	if h.signaled(70002) {
		t.Fatal("the OSS gateway signaled another account's agent")
	}
}

// A release thaws at once, and Stop ends the loop cleanly mid-engagement.
func TestOSSEmergencyStopContainReleaseAndStop(t *testing.T) {
	h := newESContainTestHost()
	withESContainTestSeams(t, h)
	cfg := config.DefaultConfig()
	rt := newESContainTestRuntime(t, cfg)
	c := newOSSEmergencyStopContain(context.Background(), rt, func() *config.Config { return cfg })
	if c == nil {
		t.Fatal("not wired")
	}
	t.Cleanup(c.Stop)
	rt.OnChange(c.onChange)

	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-oss-contain", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeContain, Scope: emergencystop.Scope{All: true},
		Reason: "contain until released",
	})
	waitESContain(t, "the own agent to be frozen", 5*time.Second, func() bool { return h.isFrozen(70001) })
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-oss-release", Issuer: emergencystop.LocalAdminIssuer, Seq: 2,
		Action: emergencystop.ActionRelease, Scope: emergencystop.Scope{All: true}, Reason: "release",
	})
	waitESContain(t, "the release to thaw the agent", 5*time.Second, func() bool { return !h.isFrozen(70001) })
	waitESContain(t, "the loop to exit after the release", 5*time.Second, func() bool { return !c.isRunning() })

	// Stop while engaged: the loop ends and every timer is disarmed.
	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-oss-contain-2", Issuer: emergencystop.LocalAdminIssuer, Seq: 3,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeContain, Scope: emergencystop.Scope{All: true},
		Reason: "contain again",
	})
	waitESContain(t, "the loop to run", 5*time.Second, c.isRunning)
	c.Stop()
	if c.isRunning() || c.g.Armed() {
		t.Fatal("Stop must end the loop and disarm every timer")
	}
	c.Kick() // a kick after Stop starts nothing
	if c.isRunning() {
		t.Fatal("a stopped process layer must not restart")
	}
}

// Hot-reloading emergency_stop.layers.process from off -> auto initializes OSS
// process containment without a restart, and toggling auto -> off thaws frozen
// processes immediately.
func TestSidecarReconcileEmergencyStopOnConfigReloadProcessOffToAuto(t *testing.T) {
	h := newESContainTestHost()
	withESContainTestSeams(t, h)

	cur := config.DefaultConfig()
	cur.EmergencyStop.Layers.Process = config.EmergencyStopLayerOff
	rt := newESContainTestRuntime(t, cur)

	s := &Sidecar{emergencyStop: rt}
	s.publishConfig(cur)
	s.initOSSEmergencyStopContain(context.Background())
	t.Cleanup(s.stopOSSEmergencyStopContain)

	s.esContainMu.Lock()
	initial := s.esContain
	s.esContainMu.Unlock()
	if initial != nil {
		t.Fatal("expected nil esContain when started with layers.process: off")
	}

	// Hot-reload layers.process: off -> auto.
	next, err := cur.DeepCopy()
	if err != nil {
		t.Fatal(err)
	}
	next.EmergencyStop.Layers.Process = config.EmergencyStopLayerAuto
	s.publishConfig(next)
	s.reconcileEmergencyStopOnConfigReload(context.Background(), cur, next)

	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-reload-on", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeContain, Scope: emergencystop.Scope{All: true},
		Reason: "reloaded on",
	})
	waitESContain(t, "lazily initialized process layer to freeze own agent", 5*time.Second, func() bool { return h.isFrozen(70001) })

	// Hot-reload layers.process: auto -> off must thaw frozen processes.
	offAgain, err := next.DeepCopy()
	if err != nil {
		t.Fatal(err)
	}
	offAgain.EmergencyStop.Layers.Process = config.EmergencyStopLayerOff
	s.publishConfig(offAgain)
	s.reconcileEmergencyStopOnConfigReload(context.Background(), next, offAgain)
	waitESContain(t, "turning layers.process off to thaw agent", 5*time.Second, func() bool { return !h.isFrozen(70001) })
}

// Hot-reloading emergency_stop.layers.sandbox to off reconciles esSandboxes
// immediately and drops existing egress holds.
func TestSidecarReconcileEmergencyStopOnConfigReloadSandboxOffDropsHold(t *testing.T) {
	cur := config.DefaultConfig()
	rt := newESContainTestRuntime(t, cur)
	mgr := &fakeEmergencySandboxManager{
		boxes: []sandboxapi.Sandbox{{Name: "sbx-1", Harness: "claudecode"}},
		held:  map[string]string{},
	}
	s := &Sidecar{emergencyStop: rt}
	s.publishConfig(cur)
	s.esSandboxes = emergencyStopSandboxBridge{
		es: rt, rt: &sandboxRuntime{}, mgr: mgr, cfg: s.currentConfig,
		self: currentEmergencySandboxSelf(), held: map[string]string{},
	}
	rt.OnChange(s.esSandboxes.onChange)

	engageTestStop(t, rt, &emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: "es-sbx-halt", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: emergencystop.ModeHalt, Scope: emergencystop.Scope{All: true},
		Reason: "halt sandboxes",
	})
	waitESContain(t, "sandbox hold applied", 5*time.Second, func() bool { return mgr.holds() == 1 })

	off, err := cur.DeepCopy()
	if err != nil {
		t.Fatal(err)
	}
	off.EmergencyStop.Layers.Sandbox = config.EmergencyStopLayerOff
	s.publishConfig(off)
	s.reconcileEmergencyStopOnConfigReload(context.Background(), cur, off)
	waitESContain(t, "sandbox hold dropped after layers.sandbox=off reload", 5*time.Second, func() bool { return mgr.holds() == 0 })
}

// GAP-0001 regression: a managed config declaring an explicit emergency_stop
// block must compare equal to its DeepCopy under diffConfigs so startup
// reconcile (proveUnchanged) never rejects it.
func TestDiffConfigsEmergencyStopDeclaredUnchangedAfterDeepCopy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", dir)
	cfgPath := filepath.Join(dir, config.DefaultConfigName)
	raw := "config_version: 9\nemergency_stop:\n  signed_inbox: true\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	copied, err := loaded.DeepCopy()
	if err != nil {
		t.Fatalf("DeepCopy: %v", err)
	}
	diff := diffConfigs(copied, loaded)
	for _, field := range diff.Changed {
		if field == "emergency_stop" {
			t.Fatalf("diffConfigs reported spurious emergency_stop change after DeepCopy: %+v", diff)
		}
	}
}
