// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// fakeEmergencySandboxManager is the manager side of the bridge: holds per
// sandbox, a List that can fail, and the calls the bridge made.
type fakeEmergencySandboxManager struct {
	mu        sync.Mutex
	boxes     []sandboxapi.Sandbox
	listErr   error
	held      map[string]string
	released  []string
	refreshed int
}

func (m *fakeEmergencySandboxManager) List(context.Context) ([]sandboxapi.Sandbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	return append([]sandboxapi.Sandbox(nil), m.boxes...), nil
}

func (m *fakeEmergencySandboxManager) EmergencyHeld() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for name := range m.held {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (m *fakeEmergencySandboxManager) ReleaseEgress(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.held[name]; !ok {
		return false
	}
	delete(m.held, name)
	m.released = append(m.released, name)
	return true
}

func (m *fakeEmergencySandboxManager) EmergencySuspend(_ context.Context, name, why string, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held[name] = why
	return nil
}

func (m *fakeEmergencySandboxManager) RefreshPolicies() {
	m.mu.Lock()
	m.refreshed++
	m.mu.Unlock()
}

func (m *fakeEmergencySandboxManager) holds() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.held)
}

// newTestSandboxBridge is a bridge attached to mgr without a real runtime.
func newTestSandboxBridge(es *EmergencyStopRuntime, mgr *fakeEmergencySandboxManager) *emergencyStopSandboxBridge {
	return &emergencyStopSandboxBridge{
		es: es, rt: &sandboxRuntime{}, mgr: mgr, cfg: func() *config.Config { return &config.Config{} },
		self: currentEmergencySandboxSelf(), held: map[string]string{},
	}
}

func haltSnapshot(t *testing.T, id string, expiresAt int64) *emergencystop.Snapshot {
	t.Helper()
	state := emergencystop.NewEmptyState()
	state.Epoch = 3
	state.ActiveDirectives = []emergencystop.ActiveDirective{{
		Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: id, Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: emergencystop.ModeHalt, Scope: emergencystop.Scope{All: true},
			Surfaces: []string{emergencystop.SurfaceAll}, Reason: "INC-42: pause agents",
		},
		ExpiresAtUnix: expiresAt,
	}}
	return emergencystop.CompileSnapshot(state)
}

// A release lifts every hold before the manager lists its sandboxes, so a
// List that fails cannot strand a sandbox without egress.
func TestEmergencySandboxBridgeReleaseSurvivesListFailure(t *testing.T) {
	es := NewEmergencyStopRuntime(nil, nil, nil, nil, nil)
	mgr := &fakeEmergencySandboxManager{
		boxes: []sandboxapi.Sandbox{{Name: "dc-a", Harness: "claudecode", Phase: "ready"}, {Name: "dc-b", Harness: "codex", Phase: "stopped"}},
		held:  map[string]string{},
	}
	b := newTestSandboxBridge(es, mgr)
	es.snap.Store(haltSnapshot(t, "es-halt", 0))
	b.apply()
	if mgr.holds() != 2 {
		t.Fatalf("halt held %d sandboxes, want 2", mgr.holds())
	}
	mgr.mu.Lock()
	mgr.listErr = errors.New("gateway unreachable")
	mgr.mu.Unlock()
	es.snap.Store(nil)
	b.apply()
	if mgr.holds() != 0 || len(mgr.released) != 2 || mgr.refreshed == 0 {
		t.Fatalf("release with a failing List: holds=%d released=%v refreshed=%d", mgr.holds(), mgr.released, mgr.refreshed)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.held) != 0 || b.expiry != nil {
		t.Fatalf("released bridge keeps held=%v expiry=%v", b.held, b.expiry)
	}
}

// A --ttl stop arms one timer for its expiry; when it fires the sandboxes
// get their egress back without any other reload. Disengaged, or without a
// TTL, no timer exists.
func TestEmergencySandboxBridgeReleasesOnTTLExpiry(t *testing.T) {
	es := NewEmergencyStopRuntime(nil, nil, nil, nil, nil)
	mgr := &fakeEmergencySandboxManager{
		boxes: []sandboxapi.Sandbox{{Name: "dc-a", Harness: "claudecode", Phase: "ready"}},
		held:  map[string]string{},
	}
	b := newTestSandboxBridge(es, mgr)

	es.snap.Store(haltSnapshot(t, "es-forever", 0))
	b.onChange(nil)
	waitForBridge(t, "the halt to hold dc-a", func() bool { return mgr.holds() == 1 })
	b.mu.Lock()
	if b.expiry != nil {
		b.mu.Unlock()
		t.Fatal("a stop without a TTL armed an expiry timer")
	}
	b.mu.Unlock()

	expires := time.Now().Add(time.Second).Unix() + 1
	es.snap.Store(haltSnapshot(t, "es-ttl", expires))
	b.onChange(nil)
	b.mu.Lock()
	armed := b.expiry != nil
	b.mu.Unlock()
	if !armed {
		t.Fatal("a --ttl stop armed no expiry timer")
	}
	waitForBridge(t, "the TTL expiry to release dc-a", func() bool {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		return len(mgr.held) == 0 && len(mgr.released) > 0
	})
	b.mu.Lock()
	leftover := b.expiry
	b.mu.Unlock()
	if leftover != nil {
		t.Fatal("an expired stop keeps a timer armed")
	}

	// Disengaged: no timer.
	es.snap.Store(nil)
	b.onChange(nil)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.expiry != nil {
		t.Fatal("a disengaged bridge keeps a timer")
	}
}

func waitForBridge(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
