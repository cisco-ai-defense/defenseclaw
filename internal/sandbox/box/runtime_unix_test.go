// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"os"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
)

func TestBoxRuntimeRefusesUnavailableRecords(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	r.Phase = "stopped"
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.dir, 0o700) })
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.Holds("any-name"); got != backend.Unavailable {
		t.Fatalf("unsafe record directory did not hold every name: %v", got)
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := rt.RefreshHold("any-name"); got != backend.NotHeld {
		t.Fatalf("private directory did not clear unavailable state: %v", got)
	}
	if got := rt.Holds("alpha"); got != backend.Held {
		t.Fatalf("restored directory lost saved record: %v", got)
	}
}
