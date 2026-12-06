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
	privateUnderRoot := filepath.Join(dataRoot, "private-state")
	if err := os.Mkdir(privateUnderRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := check(alias, privateUnderRoot); err != nil {
		t.Fatalf("ordinary state under linked data root was refused: %v", err)
	}
	if err := check(dataRoot, alias); err == nil || !strings.Contains(err.Error(), "reparse point in path:") {
		t.Fatalf("Box state root through a junction = %v", err)
	}
}

func TestBoxDataRootSubstCannotHideBinaryOverlap(t *testing.T) {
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
	boxDrive := boxConfigSubst(t, boxBin)
	if err := check(dataRoot, boxDrive+`\`); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through state drive = %v", err)
	}
	child := filepath.Join(boxBin, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := check(dataRoot, boxDrive+`\child`); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through state drive descendant = %v", err)
	}
	dataDrive := boxConfigSubst(t, dataRoot)
	if err := check(dataDrive+`\`, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through data drive = %v", err)
	}
	sandboxDrive := boxConfigSubst(t, filepath.Join(dataRoot, "sandbox"))
	if err := check(dataRoot, sandboxDrive+`\`); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through sandbox drive = %v", err)
	}
}

func TestBoxDataRootResolvesExistingAncestorAndSandboxJunction(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	check := func(dataDir, boxDir string) error {
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.Sandbox.Box.DataDir = boxDir
		return cfg.validateBoxDataDir()
	}
	physical := filepath.Join(base, "physical")
	if err := os.Mkdir(physical, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	boxConfigJunction(t, alias, physical)
	if err := check(filepath.Join(alias, "missing"), physical); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap under missing data-root suffix = %v", err)
	}
	dataRoot := filepath.Join(base, "data")
	target := filepath.Join(base, "sandbox-target")
	for _, dir := range []string{dataRoot, target} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	boxConfigJunction(t, filepath.Join(dataRoot, "sandbox"), target)
	if err := check(dataRoot, target); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through sandbox junction = %v", err)
	}
}

func boxConfigSubst(t *testing.T, target string) string {
	t.Helper()
	for letter := 'Y'; letter >= 'M'; letter-- {
		drive := string(letter) + ":"
		if _, err := os.Lstat(drive + `\`); err == nil {
			continue
		}
		if out, err := exec.Command("subst.exe", drive, target).CombinedOutput(); err == nil {
			t.Cleanup(func() { _ = exec.Command("subst.exe", drive, "/d").Run() })
			return drive
		} else {
			t.Logf("drive unavailable for subst: %s", out)
		}
	}
	t.Fatal("no available drive letter for subst")
	return ""
}

func boxConfigJunction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create directory junction: %v: %s", err, out)
	}
}
