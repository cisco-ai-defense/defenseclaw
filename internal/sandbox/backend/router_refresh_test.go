// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

type refreshFake struct {
	*fake
	result Hold
	calls  int
}

func TestRouterCreateRefreshesARepairedOtherBackendHold(t *testing.T) {
	osb := &refreshFake{fake: newFake("openshell", "", "repaired"), result: NotHeld}
	bx := newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	sb, err := r.Create(context.Background(), sandboxapi.CreateRequest{Name: "repaired", Backend: "box"})
	if err != nil || sb == nil || sb.Name != "repaired" {
		t.Fatalf("repaired hold blocked Box create: sandbox=%+v err=%v", sb, err)
	}
	if osb.calls != 1 {
		t.Fatalf("create did not refresh the other backend's hold: %d", osb.calls)
	}
	if calls := bx.callsOf(); len(calls) != 1 || calls[0] != "Create repaired" {
		t.Fatalf("create did not reach Box after repair: %v", calls)
	}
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
