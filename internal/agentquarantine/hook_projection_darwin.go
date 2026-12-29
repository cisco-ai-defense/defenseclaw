// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// DarwinHookProjectionDirectory is the machine-owned directory shared with the installed hook.
const DarwinHookProjectionDirectory = managed.DarwinManagedInstallRoot + "/quarantine"

const darwinQuarantineProjectionPath = DarwinHookProjectionDirectory + "/" + LegacyHookProjectionName

// ReadDarwinHookProjection reads the protected projection at the fixed macOS
// Secure Client install. The projection contains only product flags.
func ReadDarwinHookProjection() (HookProjection, bool) {
	return readInstalledHookProjection(darwinQuarantineProjectionPath, readDarwinHookProjectionFile)
}

// DarwinSecureClientGatewayTrusted verifies the exact installed gateway image
// before it uses the host's quarantine projection.
func DarwinSecureClientGatewayTrusted(executable string) bool {
	return executable == managed.DarwinManagedInstallRoot+"/bin/defenseclaw-gateway" &&
		DarwinQuarantinePathTrusted(executable, false)
}

func readDarwinHookProjectionFile(path string) (HookProjection, bool) {
	// Missing state is the ordinary case before the feature is enabled. Skip
	// the ancestor ACL checks until there is a projection to read.
	if _, err := os.Lstat(path); err != nil || !DarwinQuarantinePathTrusted(path, false) {
		return HookProjection{}, false
	}
	raw, err := safefile.ReadRegularFileBounded(path, maxHookProjectionSize)
	if err != nil {
		return HookProjection{}, false
	}
	return decodeHookProjection(raw)
}

// DarwinQuarantinePathTrusted walks a fixed installed path from the root to prevent an
// untrusted ancestor from replacing a directory after we check it. Unlike
// the shared installer trust walks, every ancestor's owner, mode and ACL
// are enforced here. ValidatePathACL caches clean inode metadata verdicts.
func DarwinQuarantinePathTrusted(path string, directory bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	current := "/"
	if !trustedDarwinQuarantineElement(current, true) {
		return false
	}
	if path == current {
		return directory
	}
	parts := strings.Split(strings.TrimPrefix(path, current), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		if !trustedDarwinQuarantineElement(current, directory || i < len(parts)-1) {
			return false
		}
	}
	return true
}

func trustedDarwinQuarantineElement(path string, directory bool) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	if (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && (directory || stat.Nlink == 1) && managed.ValidatePathACL(path) == nil
}
