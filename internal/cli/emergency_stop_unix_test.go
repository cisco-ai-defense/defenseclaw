//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// The root CLI's managed store refuses state a standard user could have
// written: its reads carry the managed trust check, like the gateway's.
func TestManagedEmergencyStopStoreRejectsUntrustedState(t *testing.T) {
	dir := t.TempDir()
	esDir := filepath.Join(dir, "emergency-stop")
	if err := os.MkdirAll(esDir, 0o700); err != nil {
		t.Fatal(err)
	}
	layout := managed.StandaloneLayout{
		EmergencyStopDir:           esDir,
		EmergencyStopLockPath:      filepath.Join(esDir, "state.lock"),
		EmergencyStopLatchPath:     filepath.Join(dir, "emergency-stop.latch"),
		EmergencyStopContainedPath: filepath.Join(esDir, "contained.json"),
		GuardianAuthDir:            filepath.Join(dir, "guardian-auth"),
		DataDir:                    filepath.Join(dir, "data"),
	}
	statePath := filepath.Join(esDir, emergencystop.StateFileName)
	if err := os.WriteFile(statePath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A world-writable state.json is never trusted, whoever owns it.
	if err := os.Chmod(statePath, 0o666); err != nil {
		t.Fatal(err)
	}

	saved := emergencyStopManagedStoreTrustFn
	t.Cleanup(func() { emergencyStopManagedStoreTrustFn = saved })

	// Production check.
	emergencyStopManagedStoreTrustFn = managed.ValidateTrustedFilePath
	_, existed, err := newManagedEmergencyStopFileStore(layout).LoadState()
	if err == nil || !existed || !strings.Contains(err.Error(), "trust check failed") {
		t.Fatalf("untrusted state.json: existed=%v err=%v; want a trust check failure", existed, err)
	}

	// The check runs on the state path before it is read.
	var checked []string
	emergencyStopManagedStoreTrustFn = func(path, label string) error {
		checked = append(checked, path)
		return errors.New("untrusted " + label)
	}
	if _, _, err := newManagedEmergencyStopFileStore(layout).LoadState(); err == nil || !strings.Contains(err.Error(), "untrusted emergency-stop state") {
		t.Fatalf("injected trust failure: %v", err)
	}
	if len(checked) != 1 || checked[0] != statePath {
		t.Fatalf("trust check paths %v, want %s", checked, statePath)
	}
}

// Unix adds no inbox watch to the guardian: the path unit or the launchd
// WatchPaths job drains the signed inbox.
func TestEmergencyStopInboxWatchDirIsUnixNoop(t *testing.T) {
	if d := emergencyStopInboxWatchDirPlatform(); d != "" {
		t.Fatalf("Unix guardian inbox watch %q; want none", d)
	}
}
