// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"testing"
)

type refreshFake struct {
	*fake
	result Hold
	calls  int
}

func (f *refreshFake) RefreshHold(string) Hold {
	f.calls++
	return f.result
}

func TestRouterRefreshesAConservativeRecordHoldBeforeRouting(t *testing.T) {
	osb := &refreshFake{fake: newFake("openshell", "", "saved"), result: NotHeld}
	bx := newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	if _, err := r.Get(context.Background(), "saved"); err != nil {
		t.Fatal(err)
	}
	if osb.calls != 1 {
		t.Fatalf("conservative record was not refreshed: %d", osb.calls)
	}
	if calls := bx.callsOf(); len(calls) != 1 || calls[0] != "Get saved" {
		t.Fatalf("repaired hold did not route to configured backend: %v", calls)
	}
}
