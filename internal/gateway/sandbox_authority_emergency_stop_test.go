// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// emergencySandboxSnapshot is a snapshot with one active directive.
func emergencySandboxSnapshot(t *testing.T, id string, mode emergencystop.Mode, scope emergencystop.Scope, surfaces ...string) *emergencystop.Snapshot {
	t.Helper()
	if len(surfaces) == 0 {
		surfaces = []string{emergencystop.SurfaceAll}
	}
	state := emergencystop.NewEmptyState()
	state.Epoch = 4
	state.ActiveDirectives = []emergencystop.ActiveDirective{{
		Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: id, Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: mode, Scope: scope, Surfaces: surfaces, Reason: "INC-42: pause agents",
		},
		IngestedAt: "2026-12-18T00:00:00Z",
	}}
	snap := emergencystop.CompileSnapshot(state)
	if snap == nil {
		t.Fatal("no snapshot")
	}
	return snap
}

// attachEmergencyStop gives the fixture's API server a live Emergency Stop
// runtime whose snapshot the test sets (nil: released).
func (f *sandboxFixture) attachEmergencyStop() *EmergencyStopRuntime {
	rt := NewEmergencyStopRuntime(nil, nil, nil, nil, nil)
	f.api.SetEmergencyStop(rt)
	return rt
}

func isSandboxEmergencyRefusal(t *testing.T, what string, code int, reason, body string) {
	t.Helper()
	if code != http.StatusGone || reason != sandboxrelay.ReasonEmergencyStop || !strings.Contains(body, "Emergency Stop") ||
		!strings.Contains(body, "INC-42") {
		t.Fatalf("%s under Emergency Stop: %d %s %s", what, code, reason, body)
	}
}

// Layer 3 on the managed gateway. At deny the sandbox routes are as they
// are (Layer 1 refuses the actions). From halt on, and in the fail-closed
// state, no new sandbox starts (resolve, bind, restart: 410
// ReasonEmergencyStop with the directive's words), relayed calls of a
// covered registration are refused with the suspended generation so the
// daemon polls at once, and policy/current answers Suspended (Stop from
// contain on) with a generation that moved. Nothing is revoked: on release
// every answer is as before the stop, the generation back to what it was.
func TestSandboxAuthorityEmergencyStopSuspendsAndReleases(t *testing.T) {
	prevBudget := sandboxBudgetLimits[sandboxBudgetPolicy]
	sandboxBudgetLimits[sandboxBudgetPolicy] = sandboxBudgetLimit{Rate: 1000, Burst: 1000, InFlight: 8}
	t.Cleanup(func() { sandboxBudgetLimits[sandboxBudgetPolicy] = prevBudget })
	f := newSandboxFixture(t, config.EnterpriseEnrollmentConfig{}, nil)
	f.setGroups(sbxAlice, "dc-sbx-contractors")
	running := f.live(sbxAlice, 1)
	pending := f.resolve(sbxAlice, claudeResolve())
	code, before := f.current(sbxAlice, running.Registration.ID)
	if code != http.StatusOK || before.Suspended != nil || before.Generation == 0 {
		t.Fatalf("policy/current before the stop: %d %+v", code, before)
	}
	es := f.attachEmergencyStop()

	// deny: nothing changes for sandboxes.
	es.snap.Store(emergencySandboxSnapshot(t, "es-deny-1", emergencystop.ModeDeny, emergencystop.Scope{All: true}))
	if code, cur := f.current(sbxAlice, running.Registration.ID); code != http.StatusOK || cur.Suspended != nil || cur.Generation != before.Generation {
		t.Fatalf("policy/current at deny: %d %+v", code, cur)
	}
	if rec := f.hook(sbxAlice, running.Registration.ID, "claudecode", nil); rec.Code != http.StatusOK {
		t.Fatalf("relayed hook at deny: %d %s", rec.Code, rec.Body.String())
	}

	// halt: refused starts, refused relayed calls, a suspension.
	es.snap.Store(emergencySandboxSnapshot(t, "es-halt-1", emergencystop.ModeHalt, emergencystop.Scope{All: true}))
	rec := f.do(sbxAlice, http.MethodPost, sandboxrelay.PathPolicyResolve, claudeResolve(), map[string]string{sandboxrelay.ConnectorHeader: "claudecode"})
	isSandboxEmergencyRefusal(t, "resolve", rec.Code, errorReason(t, rec), rec.Body.String())
	rec = f.bind(sbxAlice, pending.Registration.ID, 7)
	isSandboxEmergencyRefusal(t, "bind", rec.Code, errorReason(t, rec), rec.Body.String())
	rec = f.do(sbxAlice, http.MethodPost, sandboxrelay.PathRegistrations+running.Registration.ID+sandboxrelay.RegistrationRestartSub, map[string]int{"v": 1}, nil)
	isSandboxEmergencyRefusal(t, "restart", rec.Code, errorReason(t, rec), rec.Body.String())
	rec = f.hook(sbxAlice, running.Registration.ID, "claudecode", nil)
	isSandboxEmergencyRefusal(t, "relayed hook", rec.Code, errorReason(t, rec), rec.Body.String())
	code, cur := f.current(sbxAlice, running.Registration.ID)
	if code != http.StatusOK || cur.Suspended == nil || cur.Revoked || cur.Floor == nil {
		t.Fatalf("policy/current at halt: %d %+v", code, cur)
	}
	s := cur.Suspended
	if s.Reason != sandboxrelay.ReasonEmergencyStop || s.DirectiveID != "es-halt-1" || s.Mode != "halt" || s.Stop || !strings.Contains(s.Message, "INC-42") {
		t.Fatalf("suspension at halt: %+v", s)
	}
	if cur.Generation == before.Generation {
		t.Fatal("the suspension did not move the generation")
	}
	if got := rec.Header().Get(sandboxrelay.GenerationHeader); got != strconv.FormatUint(cur.Generation, 10) {
		t.Fatalf("the refused relayed call names generation %q, policy/current %d", got, cur.Generation)
	}
	// A state report of the suspended sandbox is answered too.
	if code, rep := f.report(sbxAlice, running.Registration.ID, true); code != http.StatusOK || rep.Suspended == nil {
		t.Fatalf("running report at halt: %d %+v", code, rep)
	}

	// contain: the suspension stops the sandbox.
	es.snap.Store(emergencySandboxSnapshot(t, "es-contain-1", emergencystop.ModeContain, emergencystop.Scope{All: true}))
	if _, cur := f.current(sbxAlice, running.Registration.ID); cur.Suspended == nil || !cur.Suspended.Stop || cur.Suspended.Mode != "contain" {
		t.Fatalf("suspension at contain: %+v", cur.Suspended)
	}

	// The fail-closed state suspends without stopping.
	es.snap.Store(emergencystop.InvalidSnapshot(9, "state.json is corrupt"))
	if _, cur := f.current(sbxAlice, running.Registration.ID); cur.Suspended == nil || cur.Suspended.Stop || cur.Suspended.Mode != "invalid" {
		t.Fatalf("suspension in the fail-closed state: %+v", cur.Suspended)
	}

	// Scoped to another user, or to another connector: alice's sandbox runs.
	bob := uint32(sbxBob.UID)
	es.snap.Store(emergencySandboxSnapshot(t, "es-bob-1", emergencystop.ModeTerminate, emergencystop.Scope{Users: []emergencystop.UserSelector{{UID: &bob}}}))
	if _, cur := f.current(sbxAlice, running.Registration.ID); cur.Suspended != nil {
		t.Fatalf("a stop of another user suspended alice: %+v", cur.Suspended)
	}
	es.snap.Store(emergencySandboxSnapshot(t, "es-codex-1", emergencystop.ModeHalt, emergencystop.Scope{Connectors: []string{"codex"}}))
	if rec := f.hook(sbxAlice, running.Registration.ID, "claudecode", nil); rec.Code != http.StatusOK {
		t.Fatalf("a codex stop refused a claudecode sandbox: %d %s", rec.Code, rec.Body.String())
	}
	// A stop that leaves out the sandbox surface leaves sandboxes alone.
	es.snap.Store(emergencySandboxSnapshot(t, "es-hooks-1", emergencystop.ModeHalt, emergencystop.Scope{All: true}, emergencystop.SurfaceProxy))
	if _, cur := f.current(sbxAlice, running.Registration.ID); cur.Suspended != nil {
		t.Fatalf("a proxy-only stop suspended a sandbox: %+v", cur.Suspended)
	}
	// Scoped to the registration itself.
	es.snap.Store(emergencySandboxSnapshot(t, "es-reg-1", emergencystop.ModeHalt, emergencystop.Scope{Sandboxes: []string{running.Registration.ID}}))
	if _, cur := f.current(sbxAlice, running.Registration.ID); cur.Suspended == nil || cur.Suspended.DirectiveID != "es-reg-1" {
		t.Fatalf("a stop of this registration: %+v", cur.Suspended)
	}

	// Released: nothing was revoked, the generation is back.
	es.snap.Store(nil)
	auth, err := f.api.sandboxAuth()
	if err != nil {
		t.Fatal(err)
	}
	if reg, ok, err := auth.store.Get(sbxAlice.UID, running.Registration.ID); err != nil || !ok || reg.State == sandboxreg.StateRevoked {
		t.Fatalf("the registration after the release: %+v %v %v", reg, ok, err)
	}
	if code, cur := f.current(sbxAlice, running.Registration.ID); code != http.StatusOK || cur.Suspended != nil || cur.Generation != before.Generation {
		t.Fatalf("policy/current after the release: %d %+v (generation before %d)", code, cur, before.Generation)
	}
	if rec := f.hook(sbxAlice, running.Registration.ID, "claudecode", nil); rec.Code != http.StatusOK {
		t.Fatalf("relayed hook after the release: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.bind(sbxAlice, pending.Registration.ID, 7); rec.Code != http.StatusOK {
		t.Fatalf("bind after the release: %d %s", rec.Code, rec.Body.String())
	}
	f.resolve(sbxAlice, claudeResolve())
}

// The ladder of the sandbox layer and the suspended generation.
func TestSandboxEmergencyLadder(t *testing.T) {
	for _, tc := range []struct {
		dec           emergencystop.Decision
		covers, stops bool
	}{
		{emergencystop.Decision{}, false, false},
		{emergencystop.Decision{Matched: true, Mode: emergencystop.ModeDeny}, false, false},
		{emergencystop.Decision{Matched: true, Mode: emergencystop.ModeHalt}, true, false},
		{emergencystop.Decision{Matched: true, Mode: emergencystop.ModeContain}, true, true},
		{emergencystop.Decision{Matched: true, Mode: emergencystop.ModeTerminate}, true, true},
		{emergencystop.Decision{Matched: true, Invalid: true, Mode: emergencystop.ModeDeny}, true, false},
	} {
		if got := sandboxEmergencyCovers(tc.dec); got != tc.covers {
			t.Errorf("covers(%+v) = %v", tc.dec, got)
		}
		if got := sandboxEmergencyStops(tc.dec); got != tc.stops {
			t.Errorf("stops(%+v) = %v", tc.dec, got)
		}
	}
	halt := &sandboxrelay.SuspendedPolicy{Reason: sandboxrelay.ReasonEmergencyStop, DirectiveID: "es-1", Mode: "halt"}
	contain := &sandboxrelay.SuspendedPolicy{Reason: sandboxrelay.ReasonEmergencyStop, DirectiveID: "es-1", Mode: "contain", Stop: true}
	for _, gen := range []uint64{0, 1, 12345, 1 << 62} {
		h, c := sandboxSuspendedGeneration(gen, halt), sandboxSuspendedGeneration(gen, contain)
		if h == gen || c == gen || h == c || h == 0 || c == 0 {
			t.Fatalf("generation %d: halt %d contain %d", gen, h, c)
		}
		if sandboxSuspendedGeneration(gen, nil) != gen || sandboxSuspendedGeneration(gen, halt) != h {
			t.Fatalf("generation %d is not stable", gen)
		}
	}
	off := &config.Config{}
	off.EmergencyStop.Layers.Sandbox = config.EmergencyStopLayerOff
	if sandboxEmergencyLayerOn(off) || !sandboxEmergencyLayerOn(&config.Config{}) || !sandboxEmergencyLayerOn(nil) {
		t.Fatal("emergency_stop.layers.sandbox is not followed")
	}
}

// The per-user gateway's gate: the gateway's own account, the sandbox's
// connector and name; nothing while disengaged or with the layer off.
func TestEmergencyStopSandboxBridgeGate(t *testing.T) {
	es := NewEmergencyStopRuntime(nil, nil, nil, nil, nil)
	cfg := &config.Config{}
	b := &emergencyStopSandboxBridge{es: es, cfg: func() *config.Config { return cfg }, self: currentEmergencySandboxSelf()}
	if why := b.gate("dc-a", "claudecode"); why != "" {
		t.Fatalf("disengaged gate = %q", why)
	}
	es.snap.Store(emergencySandboxSnapshot(t, "es-cc-1", emergencystop.ModeHalt, emergencystop.Scope{Connectors: []string{"claudecode"}}))
	if why := b.gate("dc-a", "claudecode"); !strings.Contains(why, "INC-42") {
		t.Fatalf("a claudecode stop on a claudecode sandbox = %q", why)
	}
	if why := b.gate("dc-b", "codex"); why != "" {
		t.Fatalf("a claudecode stop on a codex sandbox = %q", why)
	}
	es.snap.Store(emergencySandboxSnapshot(t, "es-deny-1", emergencystop.ModeDeny, emergencystop.Scope{All: true}))
	if why := b.gate("dc-a", "claudecode"); why != "" {
		t.Fatalf("deny gates sandboxes: %q", why)
	}
	es.snap.Store(emergencySandboxSnapshot(t, "es-box-1", emergencystop.ModeTerminate, emergencystop.Scope{Sandboxes: []string{"dc-b"}}))
	if b.gate("dc-b", "codex") == "" || b.gate("dc-a", "codex") != "" {
		t.Fatal("a stop of one sandbox by name")
	}
	if dec, covered := b.decide("dc-b", "codex"); !covered || !sandboxEmergencyStops(dec) {
		t.Fatalf("terminate must stop: %+v", dec)
	}
	cfg.EmergencyStop.Layers.Sandbox = config.EmergencyStopLayerOff
	if why := b.gate("dc-b", "codex"); why != "" {
		t.Fatalf("the layer is off: %q", why)
	}
}
