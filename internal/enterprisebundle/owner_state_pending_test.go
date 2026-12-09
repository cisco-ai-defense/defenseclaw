// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle

import (
	"os"
	"strings"
	"testing"
)

func TestSaveOwnerPendingPreservesConfirmedDecision(t *testing.T) {
	s := testStore(t)
	ref := func(n int) *Ref {
		id := testBundleID(n)
		return &Ref{BundleID: id, Version: uint64(n), ManifestSHA256: strings.Repeat("a", 64), Dir: VersionDirName(uint64(n), id)}
	}
	owner := func(r *Ref, name string) *OwnerState {
		return &OwnerState{SchemaVersion: OwnerStateSchemaVersion, BundleID: r.BundleID, BundleVersion: r.Version, ManifestSHA256: r.ManifestSHA256, Owner: name, Overlay: name, Reason: OwnerReasonBundleApply}
	}
	a, b, c := ref(1), ref(2), ref(3)
	if err := s.saveState(State{Current: b, Floor: b.Version}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeOwnerStates(owner(a, "old"), owner(b, "confirmed")); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveOwnerPending(owner(c, "next")); err != nil {
		t.Fatal(err)
	}
	current, pending, err := s.LoadOwnerStates()
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := s.OwnerOverlayFor(b)
	if err != nil {
		t.Fatal(err)
	}
	if current.Owner != "confirmed" || pending.Owner != "next" || overlay != "confirmed" {
		t.Fatalf("owner decisions after next pending: current=%v pending=%v", current.Owner, pending.Owner)
	}
}

func TestOwnerOverlayForRefusesUnreadableState(t *testing.T) {
	s := testStore(t)
	if err := os.MkdirAll(s.LifecycleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.OwnerStatePath(), []byte("invalid owner state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OwnerOverlayFor(&Ref{BundleID: testBundleID(1), Version: 1}); err == nil {
		t.Fatal("unreadable owner state selected the base config")
	}
}
