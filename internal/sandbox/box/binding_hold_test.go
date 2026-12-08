// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestBoxBindingHoldKeepsItsNamespaceThroughUncertainty(t *testing.T) {
	s := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	rec.Phase = "stopped"
	rec.BindingID = "sb_0123456789abcdef0123456789abcdef"
	if err := s.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	owned := sandboxauth.Binding{ID: rec.BindingID, SandboxID: "box:" + rec.ID, SandboxName: rec.Name}
	if got := r.BindingHold(owned); got != backend.Held {
		t.Fatalf("loaded Box binding hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{SandboxName: rec.Name}); got != backend.Held {
		t.Fatalf("loaded Box name hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{SandboxName: "absent"}); got != backend.NotHeld {
		t.Fatalf("absent Box name hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "other", SandboxID: owned.SandboxID, SandboxName: rec.Name}); got != backend.Unavailable {
		t.Fatalf("mismatched Box binding hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "orphan", SandboxID: "box:bx-000000000002", SandboxName: "missing"}); got != backend.Unavailable {
		t.Fatalf("Box binding awaiting orphan sweep = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "foreign", SandboxID: rec.ID, SandboxName: rec.Name}); got != backend.NotHeld {
		t.Fatalf("non-Box namespace hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "openshell", SandboxID: "sbx-1", SandboxName: rec.Name}); got != backend.NotHeld {
		t.Fatalf("another backend's binding hold = %v", got)
	}
}
