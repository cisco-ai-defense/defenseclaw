// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hookcli

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// copilotEngineFilesLocked reports whether the account the hook runs as can
// change none of files (absolute paths of regular files). Walking from each
// file up to the root, no element may be a symlink or owned by the account
// (an owner can change its mode), no file may be writable by it, and no
// folder on the way may be writable by it, unless the folder is sticky and
// the entry below it belongs to another account (a sticky folder only lets
// an account rename or remove its own entries). access(2) applies the mode
// bits, ACLs and read-only mounts. root can change everything, so the hook
// running as root never finds the files locked.
func copilotEngineFilesLocked(files ...string) bool {
	return unixEngineFilesLocked(os.Geteuid(), unix.Lstat, unix.Access, files...)
}

// unixEngineFilesLocked is copilotEngineFilesLocked for the account uid,
// with the lstat(2) and access(2) calls it makes.
func unixEngineFilesLocked(uid int, lstat func(string, *unix.Stat_t) error, access func(string, uint32) error, files ...string) bool {
	if uid == 0 {
		return false
	}
	for _, file := range files {
		if !filepath.IsAbs(file) {
			return false
		}
		element, leaf := filepath.Clean(file), true
		for {
			var st unix.Stat_t
			if lstat(element, &st) != nil {
				return false
			}
			kind := uint32(st.Mode) & unix.S_IFMT
			if int(st.Uid) == uid || (leaf && kind != unix.S_IFREG) || (!leaf && kind != unix.S_IFDIR) {
				return false
			}
			if leaf && access(element, unix.W_OK) == nil {
				return false
			}
			parent := filepath.Dir(element)
			if parent == element {
				break
			}
			if access(parent, unix.W_OK) == nil {
				var ps unix.Stat_t
				if lstat(parent, &ps) != nil || uint32(ps.Mode)&unix.S_ISVTX == 0 {
					return false
				}
			}
			element, leaf = parent, false
		}
	}
	return true
}
