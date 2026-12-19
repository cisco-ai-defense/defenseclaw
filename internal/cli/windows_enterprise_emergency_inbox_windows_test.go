// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// The Windows guardian watches the signed inbox only while
// emergency_stop.signed_inbox is on and the folder exists.
func TestEmergencyStopInboxWatchDirFollowsSignedInbox(t *testing.T) {
	savedCfg, savedSC, savedManaged, savedStore := cfg, emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopManagedStoreFn
	t.Cleanup(func() {
		cfg, emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopManagedStoreFn = savedCfg, savedSC, savedManaged, savedStore
	})
	layout := emergencystop.OSSLayout(t.TempDir())
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: layout})
	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return true }
	emergencyStopManagedStoreFn = func() (emergencystop.Store, string, error) { return store, "", nil }

	cfg = &config.Config{}
	if err := os.MkdirAll(layout.InboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if d := emergencyStopInboxWatchDirPlatform(); d != "" {
		t.Fatalf("signed_inbox off: watch %q, want none", d)
	}
	cfg.EmergencyStop.SignedInbox = true
	if d := emergencyStopInboxWatchDirPlatform(); d != filepath.Clean(layout.InboxDir) {
		t.Fatalf("signed_inbox on: watch %q, want %q", d, layout.InboxDir)
	}
	emergencyStopSecureClientFn = func() bool { return true }
	if d := emergencyStopInboxWatchDirPlatform(); d != "" {
		t.Fatalf("Secure Client: watch %q, want none", d)
	}
	emergencyStopSecureClientFn = func() bool { return false }
	if err := os.Remove(layout.InboxDir); err != nil {
		t.Fatal(err)
	}
	if d := emergencyStopInboxWatchDirPlatform(); d != "" {
		t.Fatalf("missing inbox folder: watch %q, want none", d)
	}
}
