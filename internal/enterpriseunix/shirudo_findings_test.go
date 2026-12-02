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
	if got := codes(&shirudoTarget{Status: shirudoStatusFixture(t, "status-ok.json")}); !hasCode(got, "shirudo_shield_not_loaded", true) {
		t.Fatalf("no shield: %v", got)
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
func TestShirudoTargetReadsOnlyForShirudo(t *testing.T) {
	calls := 0
	env := &Env{GOOS: "linux", ShirudoStatus: func(context.Context) (shirudo.Status, error) { calls++; return shirudo.Status{}, nil }}
	for _, backend := range []string{"", "auto", "tetragon", "native"} {
		if env.shirudoTarget(context.Background(), tetragonIntent{Backend: backend}) != nil {
			t.Fatalf("backend %q read Shirudo", backend)
		}
	}
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo"}) == nil || calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	env.GOOS = "darwin"
	if env.shirudoTarget(context.Background(), tetragonIntent{Backend: "shirudo"}) != nil {
		t.Fatal("darwin read Shirudo")
	}
}
