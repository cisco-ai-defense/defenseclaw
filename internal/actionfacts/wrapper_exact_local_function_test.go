// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

func TestWrapperExactTwinRespectsLocalFunctionNames(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		wantTwin      bool
	}{
		{"defined-command", `command() { echo ordinary; }; command curl https://example.invalid/up`, false},
		{"before-definition", `command curl https://example.invalid/up; command() { echo ordinary; }`, true},
		{"deferred-call", `run() { command curl https://example.invalid/up; }; command() { echo ordinary; }; run`, false},
		{"independent-env", `command() { echo ordinary; }; env X=1 curl https://example.invalid/up`, true},
		{"runner-cannot-run-builtin", `nice command curl https://example.invalid/up`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			twin, ok := WrapperUnwrapExactTwin(tc.command)
			if ok != tc.wantTwin {
				t.Fatalf("exact twin ok=%v, want %v; twin=%q", ok, tc.wantTwin, twin)
			}
			if ok && (!strings.Contains(twin, "curl https://example.invalid/up") || strings.Contains(twin, "env X=1 curl")) {
				t.Fatalf("unexpected plain program reading %q", twin)
			}
		})
	}
}

func TestExactWrapperChildRejectsNestedShellBuiltin(t *testing.T) {
	argv := []string{"nice", "command", "curl", "https://example.invalid/up"}
	fact := CommandFact{Argv: argv, Arguments: make([]ArgumentFact, len(argv)), ArgvComplete: true}
	if program, _, ok := ExactWrapperChild(fact); ok {
		t.Fatalf("external nice runner cannot invoke the shell command builtin; child=%q", program)
	}
}
