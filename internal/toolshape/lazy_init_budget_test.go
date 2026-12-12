// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package toolshape_test

import (
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"

	_ "github.com/defenseclaw/defenseclaw/internal/toolshape"
)

// WS-3 lazy table init regression guard: 25 eager regexp.MustCompile calls across sql.go, toolshape.go, and pagescript.go previously allocated ~346 KiB (2,710 allocs) during package init.
// Because this test lives in package toolshape_test, Go initializes the production
// internal/toolshape package without any *_test.go package variables.
func TestToolshapePackageInitBudget(t *testing.T) {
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
	re := regexp.MustCompile(`(?m)^init github\.com/defenseclaw/defenseclaw/internal/toolshape @[^\n]*?, ([0-9]+) bytes, ([0-9]+) allocs`)
	m := re.FindSubmatch(output)
	if m == nil {
		t.Log("internal/toolshape has no inittrace entry (0 bytes, 0 allocs)")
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
	t.Logf("internal/toolshape production package init: %d bytes, %d allocs", bytesAlloc, allocs)
	const maxInitBytes = 32 << 10
	if bytesAlloc > maxInitBytes {
		t.Fatalf("internal/toolshape init allocated %d bytes (%d allocs), want <= %d bytes (tables/regexps must remain lazy)", bytesAlloc, allocs, maxInitBytes)
	}
}
