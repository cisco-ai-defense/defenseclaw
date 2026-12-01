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
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// copilotUserHookFileMode is the mode DefenseClaw writes the per-user
// Copilot Local hook file with (writePrivateUserFile's temp file).
const copilotUserHookFileMode os.FileMode = 0o600

// copilotUserHookModeDrift reports a mode-only tamper of the per-user
// Copilot Local hook file at path under home: the file is not 0600, or a
// folder between home and it no longer lets its owner list and enter it,
// or lets every account write it. The bytes can be current while the
// user's Copilot cannot read the file, which drops DefenseClaw's hooks,
// so the guardian must see it as drift (GAP-2389, GAP-2393). A folder at
// 0755, or group-writable under a user-private group, is a normal home
// layout and not drift. Only entries the account that owns home owns count:
// those are the ones the worker, running as that account, can restore, so
// drift it reports is drift the next pass clears.
func copilotUserHookModeDrift(home, path string) bool {
	homeInfo, err := os.Lstat(filepath.Clean(home))
	if err != nil {
		return false
	}
	stat, ok := homeInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	account := stat.Uid
	for _, dir := range copilotUserHookDirs(home, path) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !ownedBy(info, account) {
			continue // a missing or replaced folder is the content check's case
		}
		if copilotUserHookDirMode(info.Mode().Perm()) != info.Mode().Perm() {
			return true
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !ownedBy(info, account) {
		return false
	}
	return info.Mode().Perm() != copilotUserHookFileMode
}

// repairCopilotUserHookModes restores, as the account that owns them (the
// worker runs as the user), the folder and file modes
// copilotUserHookModeDrift checks. An entry another account owns, a link
// or anything that is not a folder or regular file is left to the content
// pass, which replaces DefenseClaw's own file outright.
func repairCopilotUserHookModes(home, path string) error {
	euid := uint32(os.Geteuid())
	var errs []error
	for _, dir := range copilotUserHookDirs(home, path) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !ownedBy(info, euid) {
			continue
		}
		if want := copilotUserHookDirMode(info.Mode().Perm()); want != info.Mode().Perm() {
			if err := os.Chmod(dir, want); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && ownedBy(info, euid) &&
		info.Mode().Perm() != copilotUserHookFileMode {
		if err := os.Chmod(path, copilotUserHookFileMode); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// copilotUserHookDirMode is perm with the owner's rwx added and the world
// write bit removed.
func copilotUserHookDirMode(perm os.FileMode) os.FileMode {
	return (perm | 0o700) &^ 0o002
}

// copilotUserHookDirs are the folders strictly below home down to path's
// folder, shallowest first.
func copilotUserHookDirs(home, path string) []string {
	home = filepath.Clean(home)
	var dirs []string
	for dir := filepath.Dir(filepath.Clean(path)); strictlyBelow(home, dir); dir = filepath.Dir(dir) {
		dirs = append([]string{dir}, dirs...)
	}
	return dirs
}

func ownedBy(info os.FileInfo, uid uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid
}
