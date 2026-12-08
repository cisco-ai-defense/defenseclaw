// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package securedlisten

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	winpath "github.com/defenseclaw/defenseclaw/internal/winpath"
)

// WindowsSocketParentDirMode is the mode passed to os.MkdirAll for
// the socket's parent directory. Windows os.Chmod respects only the
// read-only bit, so this constant primarily documents intent — the
// authoritative access control is the DACL applied by
// ApplyBaselineIPCACL below.
const WindowsSocketParentDirMode = os.FileMode(0o750)

// ValidateWindowsSocketPathShape enforces checks 1-3 of the Windows IPC socket
// path contract: absolute path, matching basename, and parent directory named
// "ipc".
func ValidateWindowsSocketPathShape(socketPath, baseName string) (string, error) {
	if socketPath == "" {
		return "", fmt.Errorf("ipc: socket path is empty")
	}
	if !filepath.IsAbs(socketPath) {
		return "", fmt.Errorf("ipc: socket path override must be absolute: %s", socketPath)
	}
	clean := filepath.Clean(socketPath)
	if filepath.Base(clean) != baseName {
		return "", fmt.Errorf("ipc: socket path override must end in %q (got %s)", baseName, clean)
	}
	parent := filepath.Clean(filepath.Dir(clean))
	if filepath.Base(parent) != "ipc" {
		return "", fmt.Errorf("ipc: socket path override must live under an 'ipc' directory (got parent %s)", parent)
	}
	return parent, nil
}

// ValidateWindowsSocketPathFor enforces the full Windows IPC socket anchor:
// shape checks 1-3 plus exact case-insensitive match against the trusted
// managed IPC directory.
func ValidateWindowsSocketPathFor(socketPath, baseName string) error {
	parent, err := ValidateWindowsSocketPathShape(socketPath, baseName)
	if err != nil {
		return err
	}
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return fmt.Errorf("ipc: resolve trusted program files root: %w", err)
	}
	if programFiles == "" {
		return fmt.Errorf("ipc: trusted program files root is empty; refusing to bind IPC surface")
	}
	// The managed IPC directory follows the service's enterprise profile pin
	// (Secure Client or standalone), exactly as the sensor helper and the
	// gateway resolve it; without a pin it is the Secure Client directory.
	trustedParent := winpath.ManagedIPCDir()
	if trustedParent == "" {
		return fmt.Errorf("ipc: trusted managed IPC directory is unresolved; refusing to bind IPC surface")
	}
	if !strings.EqualFold(parent, trustedParent) {
		return fmt.Errorf(
			"ipc: socket path override must live under the trusted managed root %q (got parent %q)",
			trustedParent, parent,
		)
	}
	return nil
}

// listenSecuredForOS is the Windows bind. Mode bits and uid/gid do not
// map to DACLs, so the boundary is the ACL applied to the directory
// and the socket, plus two refusals that have to happen before either.
func listenSecuredForOS(ctx context.Context, spec ListenSpec) (net.Listener, error) {
	// An override pointing outside the dedicated directory would have
	// its original DACL REPLACED by the baseline below -- including
	// ACEs an unrelated installer relies on.
	if err := ValidateWindowsSocketPathFor(spec.Path, spec.BaseName); err != nil {
		return nil, err
	}
	dir := dirOf(spec.Path)
	if err := os.MkdirAll(dir, WindowsSocketParentDirMode); err != nil {
		return nil, fmt.Errorf("ipc: mkdir %s: %w", dir, err)
	}
	// A local user who pre-creates a junction at the target directory
	// before the daemon starts would otherwise have the baseline ACL
	// rewritten onto the junction's target, which they control. The
	// walk goes to the volume root so an ancestor junction is refused
	// too.
	if err := winpath.RejectReparseChain(dir); err != nil {
		return nil, fmt.Errorf("ipc: reject reparse chain %s: %w", dir, err)
	}
	// Both sockets share this parent. Keep the baseline traverse/list ACL on
	// the directory so ordinary UI IPC clients can path-resolve their socket;
	// it deliberately grants no create right, so that does not weaken the
	// helper socket's separate, gateway-only DACL below.
	if err := ApplyBaselineIPCACL(dir, ACLObjectDirectory); err != nil {
		return nil, err
	}
	if err := os.Remove(spec.Path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("ipc: remove stale socket %s: %w", spec.Path, err)
	}

	var lc net.ListenConfig
	inner, err := lc.Listen(ctx, "unix", spec.Path)
	if err != nil {
		return nil, fmt.Errorf("ipc: listen unix %s: %w", spec.Path, err)
	}
	applySocketACL := ApplyBaselineIPCACL
	if spec.GatewayOnly {
		applySocketACL = ApplyGatewayOnlyIPCACL
	}
	if err := applySocketACL(spec.Path, ACLObjectSocketFile); err != nil {
		_ = inner.Close()
		return nil, err
	}
	return inner, nil
}
