//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGAP2389CopilotHookFileModeTamperIsDriftAndHealed: a standard user's
// chmod of DefenseClaw's per-user Copilot Local hook file (000, 666, 644)
// or of its folder (000, 0777) leaves the bytes current, so the guardian's
// byte compare saw nothing to fix and the user's Copilot lost the hook.
// The state must call it drift and the as-user pass must restore the
// modes (GAP-2389 macOS, GAP-2393 Linux). A 0755 folder is a normal home
// layout and stays.
func TestGAP2389CopilotHookFileModeTamperIsDriftAndHealed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 000 file; the worker runs as the user")
	}
	home := t.TempDir()
	ensure := func() {
		t.Helper()
		if _, err := EnsureCopilotVSCodeUser(CopilotVSCodeUserRequest{
			Home: home, GOOS: "linux", HookBinary: testHookBinary, HookFile: true,
		}); err != nil {
			t.Fatalf("ensure: %v", err)
		}
	}
	state := func() bool {
		file, _ := CopilotVSCodeUserState(home, "linux", testHookBinary)
		return file
	}
	ensure()
	path := CopilotVSCodeLocalHookFilePath(home)
	hooksDir := filepath.Dir(path)
	copilotDir := filepath.Dir(hooksDir)
	if !state() {
		t.Fatal("fresh hook file is not current")
	}
	perm := func(p string) os.FileMode {
		t.Helper()
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	t.Cleanup(func() {
		_ = os.Chmod(copilotDir, 0o700)
		_ = os.Chmod(hooksDir, 0o700)
	})
	for _, tc := range []struct {
		name   string
		target string
		mode   os.FileMode
	}{
		{"file 000", path, 0},
		{"file 666", path, 0o666},
		{"file 644", path, 0o644},
		{"hooks folder 000", hooksDir, 0},
		{"hooks folder 777", hooksDir, 0o777},
		{"copilot folder 000", copilotDir, 0},
	} {
		if err := os.Chmod(tc.target, tc.mode); err != nil {
			t.Fatal(err)
		}
		if tc.target == path && state() {
			t.Errorf("%s: state still calls the hook file current", tc.name)
		}
		if tc.target == hooksDir && tc.mode == 0o777 && state() {
			t.Errorf("%s: state still calls the hook file current", tc.name)
		}
		ensure()
		if got := perm(path); got != 0o600 {
			t.Errorf("%s: hook file mode after the pass = %o, want 600", tc.name, got)
		}
		for _, dir := range []string{copilotDir, hooksDir} {
			if got := perm(dir); got&0o700 != 0o700 || got&0o002 != 0 {
				t.Errorf("%s: folder %s mode after the pass = %o", tc.name, dir, got)
			}
		}
		if !state() {
			t.Errorf("%s: hook file not current after the pass", tc.name)
		}
	}
	// A 0755 folder is normal and stays as the user set it.
	if err := os.Chmod(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if !state() {
		t.Error("a 0755 hooks folder is called drift")
	}
	ensure()
	if got := perm(hooksDir); got != 0o755 {
		t.Errorf("0755 hooks folder changed to %o", got)
	}
}
