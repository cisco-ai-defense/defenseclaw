// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects_test

import (
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"

	_ "github.com/defenseclaw/defenseclaw/internal/effects"
)

// WS-3 lazy table init regression guard: buildPOSIXTable / buildBSDTable /
// buildWindowsTable and eager regexps/maps previously allocated ~1.69 MiB
// (3,537 allocs) on every defenseclaw-hook invocation. Test-only package-level
// regexps in effects/*_test.go account for ~130 KiB in this test binary
// (pure production internal/effects init is ~15 KiB, also asserted <= 64 KiB in
// internal/hookpaths/lazy_init_budget_test.go).
func TestEffectsPackageInitBudget(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), "GODEBUG=inittrace=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("inittrace probe failed: %v\n%s", err, output)
	}
	re := regexp.MustCompile(`(?m)^init github\.com/defenseclaw/defenseclaw/internal/effects @[^\n]*?, ([0-9]+) bytes, ([0-9]+) allocs`)
	m := re.FindSubmatch(output)
	if m == nil {
		t.Log("internal/effects has no inittrace entry (0 bytes, 0 allocs)")
		return
	}
	bytesAlloc, err := strconv.ParseInt(string(m[1]), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	allocs, err := strconv.ParseInt(string(m[2]), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("internal/effects test-binary init: %d bytes, %d allocs", bytesAlloc, allocs)
	const maxInitBytes = 256 << 10
	if bytesAlloc > maxInitBytes {
		t.Fatalf("internal/effects init allocated %d bytes (%d allocs), want <= %d bytes (tables/regexps must remain lazy)", bytesAlloc, allocs, maxInitBytes)
	}
}
