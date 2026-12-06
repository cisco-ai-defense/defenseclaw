// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxDataRootJunctionCannotHideBinaryOverlap(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	dataRoot := filepath.Join(base, "data")
	boxBin := filepath.Join(dataRoot, "sandbox", "box-bin")
	if err := os.MkdirAll(boxBin, 0o700); err != nil {
		t.Fatal(err)
	}
	check := func(dataDir, boxDir string) error {
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.Sandbox.Box.DataDir = boxDir
		return cfg.validateBoxDataDir()
	}
	if err := check(dataRoot, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("direct Box binary overlap = %v", err)
	}
	sibling := filepath.Join(base, "box-state")
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := check(dataRoot, sibling); err != nil {
		t.Fatalf("private sibling was refused: %v", err)
	}
	alias := filepath.Join(base, "data-alias")
	boxConfigJunction(t, alias, dataRoot)
	if err := check(alias, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through a junction = %v", err)
	}
	if err := check(dataRoot, alias); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("Box state root through a junction = %v", err)
	}
}

func boxConfigJunction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create directory junction: %v: %s", err, out)
	}
}
