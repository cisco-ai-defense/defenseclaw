// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2279ConnectorTestTargetRunsShardsAndTakesRaceFlags is
// rel-1-0-10:GAP-2279. This package is about 9,000 test cases, most of them a
// rendered shell hook run in bash, and as one test binary it ran about 26
// minutes on a quiet box and hit the 40 minute test timeout on a loaded one.
// make connector-test now runs it as GO_TEST_SHARDS parallel shards with the
// gateway binary built once, and CONNECTOR_TEST_FLAGS=-race adds the race
// detector to the same shards. make -n prints the recipe without running it,
// so the test pins the shape of the target on any host with make: the shard
// runner is called for this package, the shard count follows GO_TEST_SHARDS,
// a shard keeps its own GOMAXPROCS, the flag reaches go test, and without the
// flag go test gets no -race.
func TestGAP2279ConnectorTestTargetRunsShardsAndTakesRaceFlags(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "Makefile")); err != nil {
		t.Skipf("no Makefile at the repository root: %v", err)
	}
	dry := func(extra ...string) string {
		t.Helper()
		args := append([]string{"-n", "-C", root, "connector-test", "GO_TEST_SHARDS=5"}, extra...)
		out, err := exec.Command("make", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("make %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	testLine := func(recipe string) string {
		t.Helper()
		for _, l := range strings.Split(recipe, "\n") {
			if strings.Contains(l, "go test") && strings.Contains(l, "./internal/gateway/connector") {
				return l
			}
		}
		t.Fatalf("the connector-test recipe has no go test line for the package:\n%s", recipe)
		return ""
	}
	plain := dry()
	line := testLine(plain)
	if !strings.Contains(plain, "--package-dir internal/gateway/connector") {
		t.Errorf("the recipe does not run the connector package through the shard runner:\n%s", plain)
	}
	if !strings.Contains(plain, "--shard-count 5") {
		t.Errorf("the shard count does not follow GO_TEST_SHARDS:\n%s", plain)
	}
	if !strings.Contains(plain, "GOMAXPROCS=") {
		t.Errorf("a shard has no GOMAXPROCS of its own:\n%s", plain)
	}
	if strings.Contains(line, "-race") {
		t.Errorf("without CONNECTOR_TEST_FLAGS go test gets -race: %s", line)
	}
	raced := testLine(dry("CONNECTOR_TEST_FLAGS=-race"))
	if !strings.Contains(raced, "-race") {
		t.Errorf("CONNECTOR_TEST_FLAGS=-race does not reach go test: %s", raced)
	}
}
