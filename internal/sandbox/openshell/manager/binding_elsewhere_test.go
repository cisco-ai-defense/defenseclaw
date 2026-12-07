//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package manager

import (
	"errors"
	"slices"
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
