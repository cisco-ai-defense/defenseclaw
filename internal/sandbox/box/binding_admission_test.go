// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestBoxIngressAdmitsOnlyTheLiveOwnedBinding(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	rec.BindingID = "binding-101"
	r.records[rec.Name] = rec
	r.activeCreates[rec.Name] = rec.ID
	binding := sandboxauth.Binding{ID: rec.BindingID, SandboxID: "box:" + rec.ID,
		SandboxName: rec.Name, Connector: rec.Harness}
	if !r.AdmitsIngressBinding(binding) {
		t.Fatal("active creating transaction refused its exact binding")
	}
	for _, changed := range []sandboxauth.Binding{
		{ID: "foreign", SandboxID: binding.SandboxID, SandboxName: binding.SandboxName, Connector: binding.Connector},
		{ID: binding.ID, SandboxID: "box:bx-000000000102", SandboxName: binding.SandboxName, Connector: binding.Connector},
		{ID: binding.ID, SandboxID: binding.SandboxID, SandboxName: "other", Connector: binding.Connector},
		{ID: binding.ID, SandboxID: binding.SandboxID, SandboxName: binding.SandboxName, Connector: "claudecode"},
	} {
		if r.AdmitsIngressBinding(changed) {
			t.Fatalf("a foreign binding was admitted: %+v", changed)
		}
	}
	delete(r.activeCreates, rec.Name)
	if r.AdmitsIngressBinding(binding) {
		t.Fatal("abandoned creating record admitted a hook")
	}
	rec.Phase = "ready"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	r.watchedScopes[rec.Name] = scopeIdentity{id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation}
	if !r.AdmitsIngressBinding(binding) {
		t.Fatal("watched ready scope refused its exact binding")
	}
	delete(r.watchedScopes, rec.Name)
	if r.AdmitsIngressBinding(binding) {
		t.Fatal("unwatched ready scope admitted a hook")
	}
	rec.Phase = "stopped"
	if r.AdmitsIngressBinding(binding) {
		t.Fatal("stopped scope admitted a hook")
	}
}
