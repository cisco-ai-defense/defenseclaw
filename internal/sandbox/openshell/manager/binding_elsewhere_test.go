//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package manager

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestAdoptDoesNotClaimAnotherBackendsBinding(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hold       backend.Hold
		wantOrphan bool
	}{
		{name: "held", hold: backend.Held, wantOrphan: true},
		{name: "unavailable", hold: backend.Unavailable, wantOrphan: true},
		{name: "unheld", hold: backend.NotHeld},
		{name: "unheld_foreign_identity", hold: backend.NotHeld, wantOrphan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			sandboxID := ""
			if tc.name != "unheld" {
				sandboxID = "box:bx-0123456789ab"
			}
			binding, _, err := e.store.Mint(sandboxauth.Spec{
				SandboxID: sandboxID, SandboxName: "collision", Connector: "codex",
				Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy},
			})
			must(t, err)
			e.m.opts.BindingHeldElsewhere = func(b sandboxauth.Binding) backend.Hold {
				if b.ID == "" {
					return backend.NotHeld
				}
				if b.ID != binding.ID {
					t.Fatalf("ownership check saw binding %q, want %q", b.ID, binding.ID)
				}
				return tc.hold
			}
			_, err = e.client.CreateSandbox(t.Context(), "collision", &openshell.SandboxSpec{}, openshell.CreateSandboxOptions{
				Labels: map[string]string{LabelManaged: "true", LabelOwner: testOwner, LabelHarness: "codex", LabelProfile: "open"},
			})
			must(t, err)
			must(t, e.m.Reconcile(t.Context()))
			e.m.mu.Lock()
			adopted := e.m.boxes["collision"]
			gotOrphan, gotBinding := adopted.orphaned, adopted.rec.BindingID
			e.m.mu.Unlock()
			if gotOrphan != tc.wantOrphan {
				t.Fatalf("orphaned = %v, want %v", gotOrphan, tc.wantOrphan)
			}
			if tc.wantOrphan && gotBinding != "" {
				t.Fatalf("claimed another backend's binding %q", gotBinding)
			}
			if tc.hold != backend.NotHeld && e.m.Holds("collision") != backend.NotHeld {
				t.Fatal("the collision claimed another backend's route")
			}
			if !tc.wantOrphan && gotBinding != binding.ID {
				t.Fatalf("unheld binding = %q, want %q", gotBinding, binding.ID)
			}
			if _, err := e.store.Get(binding.ID); err != nil {
				t.Fatalf("binding was revoked during adoption: %v", err)
			}
		})
	}
}

func TestAdoptKeepsAnotherBackendsNameWithoutBinding(t *testing.T) {
	for _, staleBinding := range []bool{false, true} {
		name := "no_binding"
		if staleBinding {
			name = "stale_openshell_binding"
		}
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			var stale sandboxauth.Binding
			if staleBinding {
				var err error
				stale, _, err = e.store.Mint(sandboxauth.Spec{SandboxName: "collision", Connector: "codex",
					Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}})
				must(t, err)
			}
			lookedUp, checkedName := false, false
			e.m.opts.Bindings = &lookupTrackingBindings{Bindings: e.store, lookedUp: &lookedUp}
			collisionText := make(chan string, 1)
			e.m.logf = func(format string, args ...any) {
				line := fmt.Sprintf(format, args...)
				if strings.Contains(line, "held by Strands Box") {
					select {
					case collisionText <- line:
					default:
					}
				}
			}
			e.m.opts.BindingHeldElsewhere = func(b sandboxauth.Binding) backend.Hold {
				if !lookedUp {
					t.Fatal("ownership was checked before the binding lookup")
				}
				if b.ID == "" && b.SandboxName == "collision" {
					checkedName = true
					return backend.Held
				}
				return backend.NotHeld
			}
			_, err := e.client.CreateSandbox(t.Context(), "collision", &openshell.SandboxSpec{}, openshell.CreateSandboxOptions{
				Labels: map[string]string{LabelManaged: "true", LabelOwner: testOwner, LabelHarness: "codex", LabelProfile: "open"},
			})
			must(t, err)
			must(t, e.m.Reconcile(t.Context()))
			e.m.mu.Lock()
			b := e.m.boxes["collision"]
			orphaned, bindingID := b.orphaned, b.rec.BindingID
			e.m.mu.Unlock()
			if !checkedName || !orphaned || bindingID != "" || e.m.Holds("collision") != backend.NotHeld {
				t.Fatalf("name collision was not kept orphaned: checked=%v orphaned=%v binding=%q", checkedName, orphaned, bindingID)
			}
			want := "OpenShell sandbox collision has no DefenseClaw record and its name is held by Strands Box sandbox collision; remove it with `openshell sandbox delete collision`, or delete the Strands Box sandbox collision"
			select {
			case got := <-collisionText:
				if got != want {
					t.Fatalf("collision report = %q, want %q", got, want)
				}
			default:
				t.Fatal("no named collision report")
			}
			if staleBinding {
				if _, err := e.store.Get(stale.ID); err != nil {
					t.Fatalf("stale binding was revoked: %v", err)
				}
			}
		})
	}
}

func TestAdoptKeepsRecordedOpenShellBindingWhenBoxUnavailable(t *testing.T) {
	e := newEnv(t, nil)
	e.create(sandboxapi.CreateRequest{Name: "recorded"})
	e.m.mu.Lock()
	wantBinding := e.m.boxes["recorded"].rec.BindingID
	e.m.mu.Unlock()
	if wantBinding == "" {
		t.Fatal("fixture has no recorded OpenShell binding")
	}
	e.m.opts.BindingHeldElsewhere = func(b sandboxauth.Binding) backend.Hold {
		if b.ID == "" {
			return backend.Unavailable
		}
		return backend.NotHeld
	}
	must(t, e.m.Reconcile(t.Context()))
	e.m.mu.Lock()
	b := e.m.boxes["recorded"]
	gotBinding, orphaned := b.rec.BindingID, b.orphaned
	e.m.mu.Unlock()
	if orphaned || gotBinding != wantBinding || e.m.Holds("recorded") != backend.Held {
		t.Fatalf("recorded OpenShell binding changed while Box was unavailable: orphaned=%v binding=%q, want %q", orphaned, gotBinding, wantBinding)
	}
	if _, err := e.store.Get(wantBinding); err != nil {
		t.Fatalf("recorded OpenShell binding was revoked: %v", err)
	}
}

type lookupTrackingBindings struct {
	Bindings
	lookedUp *bool
}

func (s *lookupTrackingBindings) Lookup(name string) (sandboxauth.Binding, error) {
	*s.lookedUp = true
	return s.Bindings.Lookup(name)
}

func TestReconcilePreservesAnotherBackendsBinding(t *testing.T) {
	e := newEnv(t, nil)
	foreign, _, err := e.store.Mint(sandboxauth.Spec{
		SandboxID: "bx-0123456789ab", SandboxName: "foreign-box", Connector: "codex",
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy},
	})
	must(t, err)
	uncertain, _, err := e.store.Mint(sandboxauth.Spec{
		SandboxID: "bx-fedcba987654", SandboxName: "unreadable-box", Connector: "codex",
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy},
	})
	must(t, err)
	stale, _, err := e.store.Mint(sandboxauth.Spec{
		SandboxName: "stale-openshell", Connector: "claudecode",
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy},
	})
	must(t, err)
	var checked []string
	e.m.opts.BindingHeldElsewhere = func(b sandboxauth.Binding) backend.Hold {
		checked = append(checked, b.ID)
		switch b.ID {
		case foreign.ID:
			return backend.Held
		case uncertain.ID:
			return backend.Unavailable
		default:
			return backend.NotHeld
		}
	}
	must(t, e.m.Reconcile(t.Context()))
	if _, err := e.store.Get(foreign.ID); err != nil {
		t.Fatalf("another backend's binding was revoked: %v", err)
	}
	if _, err := e.store.Get(uncertain.ID); err != nil {
		t.Fatalf("an uncertain backend's binding was revoked: %v", err)
	}
	if _, err := e.store.Get(stale.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("stale OpenShell binding was kept: %v", err)
	}
	if !slices.Contains(checked, foreign.ID) || !slices.Contains(checked, uncertain.ID) || !slices.Contains(checked, stale.ID) {
		t.Fatal("ownership callback did not see both unmatched bindings")
	}
}

func TestMintBindingDoesNotReplaceAnotherBackendsBinding(t *testing.T) {
	e := newEnv(t, nil)
	spec := sandboxauth.Spec{SandboxName: "held-box", Connector: "codex",
		SandboxID: "box:bx-0123456789ab", Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}}
	owned, _, err := e.store.Mint(spec)
	must(t, err)
	e.m.opts.BindingHeldElsewhere = func(b sandboxauth.Binding) backend.Hold {
		if b.ID != owned.ID {
			t.Fatal("the ownership check used a different binding")
		}
		return backend.Held
	}
	request := sandboxauth.Spec{SandboxName: spec.SandboxName, Connector: "codex",
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}}
	if _, _, err := e.m.mintBinding(request); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("foreign binding replacement = %v", err)
	}
	if _, err := e.store.Get(owned.ID); err != nil {
		t.Fatalf("foreign binding was revoked: %v", err)
	}
	e.m.opts.BindingHeldElsewhere = func(sandboxauth.Binding) backend.Hold { return backend.Unavailable }
	if _, _, err := e.m.mintBinding(request); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("uncertain binding replacement = %v", err)
	}
	if _, err := e.store.Get(owned.ID); err != nil {
		t.Fatalf("uncertain binding was revoked: %v", err)
	}
}
