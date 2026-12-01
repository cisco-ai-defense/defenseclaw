// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelbackend

import (
	"context"
	"strings"
	"testing"
)

// countingProbes returns probes for every kind that count their calls and
// answer present.
func countingProbes(calls map[Kind]int, present map[Kind]bool) Probes {
	probes := Probes{}
	for _, kind := range []Kind{KindTetragon, KindShirudo, KindNative} {
		kind := kind
		probes[kind] = func(context.Context) Presence {
			calls[kind]++
			if present[kind] {
				return Presence{Present: true}
			}
			return Presence{Detail: "not installed"}
		}
	}
	return probes
}

// TestSelectOffProbesNothing proves mode off costs nothing: no prober runs,
// nothing is selected and nothing loads policies, whatever the drop-in names.
func TestSelectOffProbesNothing(t *testing.T) {
	for _, want := range Kinds {
		calls := map[Kind]int{}
		got := Select(context.Background(), true, want, countingProbes(calls, map[Kind]bool{KindShirudo: true}))
		if len(calls) != 0 {
			t.Fatalf("off with backend %s probed %v", want, calls)
		}
		if got.Kind != "" || got.loads() || got.Want != want {
			t.Fatalf("off with backend %s selected %+v", want, got)
		}
	}
}

func TestSelectAutoIsTetragonWithoutShirudo(t *testing.T) {
	got := Select(context.Background(), false, "", nil)
	if got.Want != KindAuto || got.Kind != KindTetragon || got.Capped || got.Reason != "" || !got.loads() {
		t.Fatalf("auto without a shirudo prober = %+v", got)
	}
	calls := map[Kind]int{}
	got = Select(context.Background(), false, KindAuto, countingProbes(calls, nil))
	if got.Kind != KindTetragon || got.Reason != "" || calls[KindShirudo] != 1 || calls[KindTetragon] != 0 {
		t.Fatalf("auto with shirudo absent = %+v, calls %v", got, calls)
	}
}

func TestSelectAutoPrefersShirudoEnforcing(t *testing.T) {
	calls := map[Kind]int{}
	got := Select(context.Background(), false, KindAuto, countingProbes(calls, map[Kind]bool{KindShirudo: true}))
	if got.Kind != KindShirudo || !strings.HasPrefix(got.Reason, ReasonShirudoEnforcing+":") || got.Capped {
		t.Fatalf("auto on a shirudo host = %+v", got)
	}
	if !got.Capabilities.Attest || got.Capabilities.RuntimePolicy || got.Capabilities.Lineage != LineageTaskBits {
		t.Fatalf("shirudo capabilities = %+v", got.Capabilities)
	}
}

// TestSelectExplicitNeverSwaps is the fail-closed rule: an explicitly named
// backend that is absent is capped, never replaced by another backend.
func TestSelectExplicitNeverSwaps(t *testing.T) {
	got := Select(context.Background(), false, KindShirudo, nil)
	if got.Kind != KindShirudo || !got.Capped || got.loads() ||
		!strings.HasPrefix(got.Reason, ReasonBackendUnavailable+": shirudo is not available in this build") {
		t.Fatalf("explicit shirudo without a prober = %+v", got)
	}
	calls := map[Kind]int{}
	got = Select(context.Background(), false, KindShirudo, countingProbes(calls, map[Kind]bool{KindTetragon: true}))
	if got.Kind != KindShirudo || !got.Capped || !strings.Contains(got.Reason, "not installed") {
		t.Fatalf("explicit shirudo absent = %+v", got)
	}
	got = Select(context.Background(), false, KindShirudo, countingProbes(calls, map[Kind]bool{KindShirudo: true}))
	if got.Kind != KindShirudo || got.Capped || got.Reason != "" || !got.loads() {
		t.Fatalf("explicit shirudo present = %+v", got)
	}
	// Tetragon as named runs its own reachability checks: no probe here.
	calls = map[Kind]int{}
	got = Select(context.Background(), false, KindTetragon, countingProbes(calls, map[Kind]bool{KindShirudo: true}))
	if got.Kind != KindTetragon || got.Capped || len(calls) != 0 {
		t.Fatalf("explicit tetragon = %+v, calls %v", got, calls)
	}
}

func TestNativeNeverLoadsPolicies(t *testing.T) {
	got := Select(context.Background(), false, KindNative, nil)
	if got.Kind != KindNative || got.Capped || got.loads() || got.Capabilities.CanEnforce {
		t.Fatalf("native = %+v", got)
	}
}

func TestParseKind(t *testing.T) {
	for value, want := range map[string]Kind{"": KindAuto, " Auto ": KindAuto, "TETRAGON": KindTetragon, "shirudo": KindShirudo, "native": KindNative} {
		got, err := ParseKind(value)
		if err != nil || got != want {
			t.Fatalf("ParseKind(%q) = %q, %v", value, got, err)
		}
	}
	for _, value := range []string{"falco", "unknown", "shirudo2"} {
		if got, err := ParseKind(value); err == nil || got != KindUnknown {
			t.Fatalf("ParseKind(%q) = %q, %v", value, got, err)
		}
	}
	// An unknown backend is capped, never run as Tetragon.
	if got := Select(context.Background(), false, KindUnknown, nil); !got.Capped || got.Kind != KindUnknown || got.loads() ||
		!strings.HasPrefix(got.Reason, ReasonBackendUnavailable+":") {
		t.Fatalf("unknown = %+v", got)
	}
	if got, err := ParseKind("falco"); err == nil || got != KindUnknown {
		t.Fatalf("ParseKind(falco) = %q, %v", got, err)
	}
}

func TestCapabilityTable(t *testing.T) {
	tg := CapabilitiesOf(KindTetragon)
	if !tg.CanEnforce || !tg.RuntimePolicy || !tg.ReadDeny || tg.Attest || tg.Lineage != LineageExecID {
		t.Fatalf("tetragon capabilities = %+v", tg)
	}
	if got := CapabilitiesOf(KindAuto); got.CanEnforce {
		t.Fatalf("auto has capabilities of its own: %+v", got)
	}
}

// loads reports whether a selection runs DefenseClaw's kernel controls:
// never in off, never when capped, never on a backend that cannot enforce.
func (s Selected) loads() bool {
	return s.Kind != "" && !s.Capped && s.Capabilities.CanEnforce
}
