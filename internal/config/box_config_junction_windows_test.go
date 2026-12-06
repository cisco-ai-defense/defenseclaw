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

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxDataRootJunctionCannotHideBinaryOverlap(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	dataRoot := testenv.PrivateSubdir(t, base, "data")
	boxBin := testenv.PrivateSubdir(t, dataRoot, "sandbox", "box-bin")
	check := func(dataDir, boxDir string) error {
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.Sandbox.Box.DataDir = boxDir
		return cfg.validateBoxDataDir()
	}
	if err := check(dataRoot, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("direct Box binary overlap = %v", err)
	}
	sibling := testenv.PrivateSubdir(t, base, "box-state")
	if err := check(dataRoot, sibling); err != nil {
		t.Fatalf("private sibling was refused: %v", err)
	}
	alias := filepath.Join(base, "data-alias")
	boxConfigJunction(t, alias, dataRoot)
	if err := check(alias, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through a junction = %v", err)
	}
	privateUnderRoot := testenv.PrivateSubdir(t, dataRoot, "private-state")
	if err := check(alias, privateUnderRoot); err != nil {
		t.Fatalf("ordinary state under linked data root was refused: %v", err)
	}
	if err := check(dataRoot, alias); err == nil || !strings.Contains(err.Error(), "reparse point in path:") {
		t.Fatalf("Box state root through a junction = %v", err)
	}
}

func TestBoxDataRootSubstCannotHideBinaryOverlap(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	dataRoot := testenv.PrivateSubdir(t, base, "data")
	boxBin := testenv.PrivateSubdir(t, dataRoot, "sandbox", "box-bin")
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
	child := testenv.PrivateSubdir(t, boxBin, "child")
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
	physical := testenv.PrivateSubdir(t, base, "physical")
	alias := filepath.Join(base, "alias")
	boxConfigJunction(t, alias, physical)
	if err := check(filepath.Join(alias, "missing"), physical); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap under missing data-root suffix = %v", err)
	}
	dataRoot := testenv.PrivateSubdir(t, base, "data")
	target := testenv.PrivateSubdir(t, base, "sandbox-target")
	boxConfigJunction(t, filepath.Join(dataRoot, "sandbox"), target)
	if err := check(dataRoot, target); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("Box binary overlap through sandbox junction = %v", err)
	}
}

func TestBoxDataRootAcceptsShortNameWithoutHidingOverlap(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	dataRoot := testenv.PrivateSubdir(t, base, "Box Data Long Name")
	boxBin := testenv.PrivateSubdir(t, dataRoot, "sandbox", "box-bin")
	state := testenv.PrivateSubdir(t, base, "Box State Long Name")
	check := func(dataDir, boxDir string) error {
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.Sandbox.Box.DataDir = boxDir
		return cfg.validateBoxDataDir()
	}
	shortState := boxConfigShortName(t, state)
	if err := check(dataRoot, shortState); err != nil {
		t.Fatalf("private state through short name was refused: %v", err)
	}
	shortRoot := boxConfigShortName(t, dataRoot)
	if err := check(shortRoot, boxBin); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
		t.Fatalf("binary overlap through short data-root spelling = %v", err)
	}
}

func boxConfigShortName(t *testing.T, path string) string {
	t.Helper()
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(ptr, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || int(n) >= len(buffer) {
		t.Fatalf("GetShortPathName: %v", err)
	}
	short := windows.UTF16ToString(buffer[:n])
	if !strings.Contains(short, "~") {
		t.Log("volume has no distinct short path spelling; long-path controls still apply")
	}
	return short
}

func TestBoxBinaryOverlapRefusesNonDriveResolvedSpelling(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{`C:\data\sandbox\box-bin`, true},
		{`S:\box-state`, true},
		{`\\localhost\C$\data\sandbox\box-bin`, false},
		{`\\?\UNC\localhost\C$\data`, false},
		{`\\?\Volume{00000000-0000-0000-0000-000000000000}\data`, false},
	} {
		if got := boxLocalVolumeSpelling(tc.path); got != tc.want {
			t.Errorf("local drive spelling %q = %v, want %v", tc.path, got, tc.want)
		}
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
