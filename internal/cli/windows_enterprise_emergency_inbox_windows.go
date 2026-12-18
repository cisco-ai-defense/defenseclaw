// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// drainEmergencyStopInboxPlatform drains the Windows signed Emergency Stop
// inbox on each guardian interval tick and reports whether any directive was
// applied (so the guardian can immediately kick Layer 4 containment).
func drainEmergencyStopInboxPlatform(ctx context.Context, w io.Writer) bool {
	applied, err := drainWindowsEmergencyStopInboxCount(ctx)
	if err != nil && w != nil {
		fmt.Fprintf(w, "[hook-guardian] emergency-stop inbox drain failed: %v\n", err)
	}
	return applied > 0
}

// emergencyStopInboxWatchDirPlatform is the signed inbox folder the Windows
// guardian adds to its fsnotify watcher while emergency_stop.signed_inbox is
// on, so a dropped directive drains on its event rather than up to an
// interval later. It is "" (no extra watch) while the inbox is off, on a
// Secure Client or unmanaged host, and until the folder exists.
func emergencyStopInboxWatchDirPlatform() string {
	if cfg == nil || !cfg.EmergencyStop.SignedInbox || emergencyStopSecureClientFn() || !emergencyStopManagedHostFn() {
		return ""
	}
	store, _, err := emergencyStopManagedStoreFn()
	if err != nil || store == nil {
		return ""
	}
	dir := store.Layout().InboxDir
	if dir == "" {
		return ""
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return ""
	}
	return filepath.Clean(dir)
}

// drainWindowsEmergencyStopInbox drains the standalone Windows signed
// Emergency Stop inbox (%ProgramData%\Cisco\DefenseClaw\etc\emergency-stop\inbox)
// for the hook guardian loop, which runs as SYSTEM. Windows has no
// path-unit equivalent, so the guardian calls this on every tick: an absent
// or empty inbox returns at once without loading config or trust anchors
// (zero idle cost). It never runs on a Secure Client or unmanaged host.
// Refused envelopes are archived to rejected/ (see emergencystop.IngestInboxDir),
// so only a transient failure (store lock busy) or an entry that cannot be
// moved out of the inbox returns an error, and the next tick retries it.
func drainWindowsEmergencyStopInbox(ctx context.Context) error {
	_, err := drainWindowsEmergencyStopInboxCount(ctx)
	return err
}

func drainWindowsEmergencyStopInboxCount(ctx context.Context) (int, error) {
	if emergencyStopSecureClientFn() || !emergencyStopManagedHostFn() {
		return 0, nil
	}
	store, _, err := emergencyStopManagedStoreFn()
	if err != nil {
		return 0, err
	}
	if !windowsEmergencyStopInboxHasEntries(store.Layout().InboxDir) {
		return 0, nil
	}
	ectx, err := resolveEmergencyStopContext(true, true, false)
	if err != nil {
		return 0, err
	}
	out, err := runEmergencyStopIngest(ctx, ectx, "", true, "")
	if out == nil {
		return 0, err
	}
	return out.Applied, err
}

// windowsEmergencyStopInboxHasEntries reports whether dir is a folder with
// at least one entry. A missing inbox is empty.
func windowsEmergencyStopInboxHasEntries(dir string) bool {
	if dir == "" {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		// Missing: nothing to drain. Any other error: let the drain report it.
		return !errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	return err == nil && len(names) > 0
}
