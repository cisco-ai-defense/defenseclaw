// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookpaths_test

import (
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"

	_ "github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// WS-3 lazy table init regression guard: eager tables, regexps, tminTables
// triggers, strings.Fields splits, and option maps across internal/effects,
// internal/actionfacts, and internal/hookpaths previously allocated ~2.36 MiB
// (~8,650 allocs) during package init on every defenseclaw-hook invocation.
// In this test binary, internal/effects (~15 KiB) and internal/actionfacts
// (~44 KiB) are pure production packages with no *_test.go variables.
func TestHookpathsPackageInitBudget(t *testing.T) {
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
	checkPkg := func(pkg string, maxBytes int64) {
		t.Helper()
		re := regexp.MustCompile(`(?m)^init ` + regexp.QuoteMeta(pkg) + ` @[^\n]*?, ([0-9]+) bytes, ([0-9]+) allocs`)
		m := re.FindSubmatch(output)
		if m == nil {
			t.Logf("%s has no inittrace entry (0 bytes, 0 allocs)", pkg)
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
		t.Logf("%s init: %d bytes, %d allocs", pkg, bytesAlloc, allocs)
		if bytesAlloc > maxBytes {
			t.Fatalf("%s init allocated %d bytes (%d allocs), want <= %d bytes (tables/regexps must remain lazy)", pkg, bytesAlloc, allocs, maxBytes)
		}
	}
	checkPkg("github.com/defenseclaw/defenseclaw/internal/effects", 64<<10)
	checkPkg("github.com/defenseclaw/defenseclaw/internal/actionfacts", 96<<10)
	checkPkg("github.com/defenseclaw/defenseclaw/internal/hookpaths", 192<<10)
}
