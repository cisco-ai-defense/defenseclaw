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

package enterpriseunix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
)

func shirudoStatusFixture(t *testing.T, name string) shirudo.Status {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "sensor", "kernelbackend", "shirudo", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	status, err := shirudo.ParseStatus(raw)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func TestShirudoBackendFindings(t *testing.T) {
	codes := func(target *shirudoTarget) map[string]bool {
		got := map[string]bool{}
		for _, f := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true, Shirudo: target,
			Intent: tetragonIntent{Key: "enterprise.kernel", Backend: "shirudo", Mode: "enforce", Configured: "enforce"}}) {
			got[f.Code] = f.Problem
		}
		return got
	}
	if got := codes(&shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json")}); !hasCode(got, "kernel_backend_shirudo", false) ||
		hasAny(got, "kernel_backend_unavailable", "shirudo_shield_not_loaded", "shirudo_verdict") {
		t.Fatalf("shield loaded: %v", got)
	}
	if got := codes(&shirudoTarget{Status: shirudoStatusFixture(t, "status-ok.json")}); !hasCode(got, "shirudo_shield_not_loaded", true) ||
		hasAny(got, "kernel_backend_shirudo", "tetragon_unavailable_shirudo_enforcing") {
		t.Fatalf("no shield (and no claim that it enforces): %v", got)
	}
	tampered := shirudoStatusFixture(t, "status-shield.json")
	tampered.Verdict = shirudo.VerdictTampered
	if got := codes(&shirudoTarget{Status: tampered}); !hasCode(got, "shirudo_verdict", true) {
		t.Fatalf("tampered: %v", got)
	}
	if got := codes(&shirudoTarget{Err: errors.New("not on this host")}); !hasCode(got, "kernel_backend_unavailable", true) {
		t.Fatalf("absent: %v", got)
	}
	notTarget := shirudoStatusFixture(t, "status-ok.json")
	notTarget.IsTarget = false
	if got := codes(&shirudoTarget{Status: notTarget}); !hasCode(got, "kernel_backend_unavailable", true) {
		t.Fatalf("not a target: %v", got)
	}
}

// Shirudo has no Tetragon approval record. A ready Shirudo status must not
// dereference that record while rendering the Tetragon-only Next footer.
func TestShirudoReadyStatusHasNoTetragonApprovalFooter(t *testing.T) {
	in := tetragonInputs{
		GOOS: "linux", HaveIntent: true,
		Intent:  tetragonIntent{Key: "enterprise.kernel", Backend: "shirudo", Mode: "enforce", Configured: "enforce"},
		Shirudo: &shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json")},
	}
	if next := statusNext(in, tetragonProbes{}, time.Now()); len(next) != 0 {
		t.Fatalf("Shirudo status has a Tetragon approval footer: %v", next)
	}
}

func hasCode(got map[string]bool, code string, problem bool) bool {
	p, ok := got[code]
	return ok && p == problem
}

func hasAny(got map[string]bool, codes ...string) bool {
	for _, c := range codes {
		if _, ok := got[c]; ok {
			return true
		}
	}
	return false
}

// The Shirudo binary runs only for a shirudo backend on Linux.
// The Shirudo target is read for a shirudo backend and for auto, as the
// helper's selection does; auto on a host that is not a Shirudo-enforcing
// target, auto in mode off, and the other backends read nothing or report
// nothing (rel-1-0-10:GAP-2571).
func TestShirudoTargetFollowsTheHelpersSelection(t *testing.T) {
	calls := 0
	status := shirudoStatusFixture(t, "status-shield.json")
	env := &Env{GOOS: "linux", ShirudoStatus: func(context.Context) (shirudo.Status, error) { calls++; return status, nil }}
	for _, backend := range []string{"tetragon", "native"} {
		if env.shirudoTarget(context.Background(), tetragonIntent{Backend: backend, Mode: "enforce"}) != nil {
			t.Fatalf("backend %q read Shirudo", backend)
		}
	}
	if calls != 0 {
		t.Fatalf("tetragon/native read Shirudo %d times", calls)
	}
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "auto", Mode: "off"}) != nil || calls != 0 {
		t.Fatalf("auto in mode off read Shirudo (%d calls)", calls)
	}
	for _, backend := range []string{"", "auto"} {
		target := env.shirudoTarget(context.Background(), tetragonIntent{Backend: backend, Mode: "observe"})
		if target == nil || !target.Auto {
			t.Fatalf("backend %q on a Shirudo-enforcing target: %+v", backend, target)
		}
	}
	if target := env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo", Mode: "observe"}); target == nil || target.Auto {
		t.Fatalf("named shirudo: %+v", target)
	}
	status.IsTarget = false
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "auto", Mode: "observe"}) != nil {
		t.Fatal("auto on a host that is not a Shirudo-enforcing target reports Shirudo")
	}
	env.ShirudoStatus = func(context.Context) (shirudo.Status, error) { return shirudo.Status{}, errors.New("not on this host") }
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "auto", Mode: "observe"}) != nil {
		t.Fatal("auto without the runtime binary reports Shirudo")
	}
	env.GOOS = "darwin"
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo"}) != nil {
		t.Fatal("darwin read Shirudo")
	}
}

// Under auto on a Shirudo-enforcing target, verify names the backend the
// helper runs and still reports an unloaded shield (rel-1-0-10:GAP-2571).
func TestShirudoFindingsUnderAuto(t *testing.T) {
	codes := func(target *shirudoTarget) map[string]bool {
		got := map[string]bool{}
		for _, f := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true, Shirudo: target,
			Intent: tetragonIntent{Key: "enterprise.kernel", Backend: "auto", Mode: "enforce", Configured: "enforce"}}) {
			got[f.Code] = f.Problem
		}
		return got
	}
	if got := codes(&shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json"), Auto: true}); !hasCode(got, "tetragon_unavailable_shirudo_enforcing", false) ||
		hasAny(got, "kernel_backend_shirudo", "kernel_backend_unavailable", "shirudo_shield_not_loaded") {
		t.Fatalf("auto, shield loaded: %v", got)
	}
	if got := codes(&shirudoTarget{Status: shirudoStatusFixture(t, "status-ok.json"), Auto: true}); !hasCode(got, "shirudo_shield_not_loaded", true) ||
		hasAny(got, "kernel_backend_shirudo", "tetragon_unavailable_shirudo_enforcing") {
		t.Fatalf("auto, no shield (and no claim that it enforces): %v", got)
	}
	if got := codes(nil); hasAny(got, "tetragon_unavailable_shirudo_enforcing", "kernel_backend_unavailable", "shirudo_shield_not_loaded") {
		t.Fatalf("auto on a Tetragon host: %v", got)
	}
}
