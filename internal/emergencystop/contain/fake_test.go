// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

func u32(v uint32) *uint32 { return &v }

// snapOf compiles an active snapshot of the given directives.
func snapOf(epoch uint64, dirs ...emergencystop.ActiveDirective) *emergencystop.Snapshot {
	return emergencystop.CompileSnapshot(&emergencystop.State{
		Schema: emergencystop.StateSchema, Epoch: epoch,
		Floors: map[string]uint64{}, ActiveDirectives: dirs,
	})
}

func directive(id string, mode emergencystop.Mode, scope emergencystop.Scope) emergencystop.ActiveDirective {
	return emergencystop.ActiveDirective{Directive: emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: id, Issuer: "local-admin", Seq: 1,
		Action: emergencystop.ActionEngage, Mode: mode, Scope: scope, Surfaces: []string{"*"}, Reason: "test",
	}}
}

func allScope() emergencystop.Scope { return emergencystop.Scope{All: true} }

// proc builds a verified user process row (uid 1001).
func proc(pid, ppid int, name, exe, cmdline string, start int) Proc {
	return Proc{
		PID: pid, PPID: ppid, Name: name, Exe: exe, Cmdline: cmdline,
		UID: u32(1001), User: "alice", StartIdentity: strconv.Itoa(start),
	}
}

func claude(pid, ppid, start int) Proc {
	return proc(pid, ppid, "claude", "/usr/local/bin/claude", "claude --resume", start)
}

// fakeHost is a mutable process table plus a recording signaler.
type fakeHost struct {
	mu    sync.Mutex
	procs map[int]Proc
	// frozen tracks the suspend state per pid.
	frozen map[int]bool
	ops    []string
	// onList runs before each listing (fork races, respawns).
	onList func(h *fakeHost, call int)
	lists  int
	// exitOnTerm pids exit at SIGTERM.
	exitOnTerm map[int]bool
	// termUnsupported mimics Windows.
	termUnsupported bool
	nonIdempotent   bool
	// failOps forces an OS error for "op:pid".
	failOps map[string]error
}

func newFakeHost(procs ...Proc) *fakeHost {
	h := &fakeHost{procs: map[int]Proc{}, frozen: map[int]bool{}, exitOnTerm: map[int]bool{}, failOps: map[string]error{}}
	for _, p := range procs {
		h.procs[p.PID] = p
	}
	return h
}

func (h *fakeHost) add(p Proc) {
	h.mu.Lock()
	h.procs[p.PID] = p
	h.mu.Unlock()
}

func (h *fakeHost) list() ([]Proc, error) {
	h.mu.Lock()
	h.lists++
	call := h.lists
	hook := h.onList
	h.mu.Unlock()
	if hook != nil {
		hook(h, call)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Proc, 0, len(h.procs))
	for _, p := range h.procs {
		out = append(out, p)
	}
	return out, nil
}

func (h *fakeHost) verify(id Identity) error {
	p, ok := h.procs[id.PID]
	if !ok {
		return ErrGone
	}
	if p.StartIdentity != id.StartIdentity || p.identity().owner() != id.owner() {
		return ErrIdentityMismatch
	}
	return nil
}

func (h *fakeHost) Signal(id Identity, op Op) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if op == OpTerminate && h.termUnsupported {
		return ErrUnsupported
	}
	if err := h.verify(id); err != nil {
		return err
	}
	if err := h.failOps[op.String()+":"+strconv.Itoa(id.PID)]; err != nil {
		return err
	}
	h.ops = append(h.ops, op.String()+":"+strconv.Itoa(id.PID))
	switch op {
	case OpFreeze:
		h.frozen[id.PID] = true
	case OpResume:
		delete(h.frozen, id.PID)
	case OpTerminate:
		if h.exitOnTerm[id.PID] {
			delete(h.procs, id.PID)
		}
	case OpKill:
		delete(h.procs, id.PID)
		delete(h.frozen, id.PID)
	}
	return nil
}

func (h *fakeHost) Alive(id Identity) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.verify(id) == nil
}

func (h *fakeHost) FreezeIsIdempotent() bool { return !h.nonIdempotent }

func (h *fakeHost) opsOf(kind string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, o := range h.ops {
		if len(o) > len(kind) && o[:len(kind)+1] == kind+":" {
			out = append(out, o[len(kind)+1:])
		}
	}
	return out
}

// fakeClock advances only through Sleep.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newEngine(t *testing.T, h *fakeHost, clock *fakeClock) *Engine {
	t.Helper()
	return &Engine{
		List:     h.list,
		Signaler: h,
		Ledger:   Ledger{Path: t.TempDir() + "/contained.json"},
		Storms:   NewStormTracker(),
		Select:   SelectOptions{SelfPID: 999999},
		Now:      clock.Now,
		Sleep: func(_ context.Context, d time.Duration) error {
			clock.advance(d)
			return nil
		},
	}
}
