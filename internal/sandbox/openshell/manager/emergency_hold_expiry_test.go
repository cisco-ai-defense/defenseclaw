// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package manager

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// An Emergency Stop hold (EmergencySuspend) ends with the stop: when its
// --ttl runs out (the gate clears) and no release pass reached the
// sandbox, its next start gets its egress back. A HoldEgress hold (a
// managed registration that ended) is a different hold and survives the
// start until ReleaseEgress.
func TestEmergencySuspendHoldClearsAtStartOnceTheGateClears(t *testing.T) {
	e := newEnv(t, nil)
	proxy := startLiveProxy(t, e)
	e.create(sandboxapi.CreateRequest{Name: "ttlbox"})

	var engaged atomic.Bool
	engaged.Store(true)
	e.m.SetEmergencyGate(func(name, _ string) string {
		if engaged.Load() && name == "ttlbox" {
			return "INC-12: contain for one hour"
		}
		return ""
	})
	if err := e.m.EmergencySuspend(context.Background(), "ttlbox", "INC-12: contain for one hour", true); err != nil {
		t.Fatalf("EmergencySuspend: %v", err)
	}
	if b := e.boxOf("ttlbox"); b == nil || b.egressHold == "" || !b.egressHoldEmergency {
		t.Fatalf("EmergencySuspend must set an Emergency Stop hold: %+v", b)
	}
	isEmergencyEgressRefusal(t, proxy, "ttlbox", "contained")

	// The TTL ran out: the gate clears, nobody called ReleaseEgress.
	engaged.Store(false)
	e.startBox("ttlbox", sandboxapi.StartRequest{})
	if b := e.boxOf("ttlbox"); b == nil || b.egressHold != "" {
		t.Fatalf("the start kept the expired stop's hold: %+v", b)
	}
	if code, body := proxy.connect(t, "ttlbox", "example.org:443"); code != http.StatusOK {
		t.Fatalf("CONNECT after the stop expired and the sandbox started = %d %+v", code, body)
	}

	// A registration hold is not the stop's: a start keeps it.
	e.create(sandboxapi.CreateRequest{Name: "gonebox", Project: e.otherProject("gone")})
	if !e.m.HoldEgress("gonebox", "the registration ended") {
		t.Fatal("HoldEgress did not find the sandbox")
	}
	// An Emergency Stop on top of it never turns it into a stop hold.
	if err := e.m.EmergencySuspend(context.Background(), "gonebox", "INC-13", false); err != nil {
		t.Fatalf("EmergencySuspend over a registration hold: %v", err)
	}
	if b := e.boxOf("gonebox"); b == nil || b.egressHoldEmergency {
		t.Fatalf("an Emergency Stop downgraded a registration hold: %+v", b)
	}
	e.stopBox("gonebox")
	e.startBox("gonebox", sandboxapi.StartRequest{})
	if b := e.boxOf("gonebox"); b == nil || b.egressHold == "" {
		t.Fatalf("a start lifted a registration hold: %+v", b)
	}
	isEmergencyEgressRefusal(t, proxy, "gonebox", "registration hold after a start")
	if !e.m.ReleaseEgress("gonebox") {
		t.Fatal("ReleaseEgress must lift the registration hold")
	}
}
