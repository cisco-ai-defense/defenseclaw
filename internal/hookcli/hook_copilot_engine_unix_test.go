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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A system install (root-owned, not writable by others) is locked for an
// ordinary account; a file the account owns is not, whatever its mode, nor
// is a symlink, a relative path or a missing file. root is never locked out.
func TestCopilotEngineFilesLockedUnix(t *testing.T) {
	system := make([]string, 0, 2)
	for _, path := range []string{"/usr/bin/env", "/usr/bin/true"} {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		system = append(system, resolved)
	}
	for _, path := range system {
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s is not a regular file here: %v", path, err)
		}
	}
	if got, want := copilotEngineFilesLocked(system...), os.Geteuid() != 0; got != want {
		t.Fatalf("system files locked = %v, want %v (euid %d)", got, want, os.Geteuid())
	}

	dir := filepath.Join(t.TempDir(), "pkg")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "copilot")
	if err := os.WriteFile(own, []byte("engine"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	link := filepath.Join(t.TempDir(), "env")
	if err := os.Symlink("/usr/bin/env", link); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string][]string{
		"own read-only file":        {own},
		"own file next to a system": {system[0], own},
		"symlink to a system file":  {link},
		"relative path":             {"usr/bin/env"},
		"missing file":              {"/usr/bin/defenseclaw-no-such-file"},
		"a folder, not a file":      {"/usr/bin"},
	} {
		if copilotEngineFilesLocked(files...) {
			t.Errorf("%s: locked, want not locked", name)
		}
	}
}

// setLockTestMode sets a Stat_t mode, a uint32 on Linux and a uint16 on
// macOS.
func setLockTestMode[T ~uint16 | ~uint32](dst *T, mode uint32) { *dst = T(mode) }

// lockTestEntry is one path of a fake file system for unixEngineFilesLocked:
// its type and owner, and whether access(2) grants the test account write.
type lockTestEntry struct {
	mode     uint32
	uid      int
	writable bool
}

// Each rule of the lock walk on a fake tree /opt/pkg/{copilot,package.json}
// owned by root (uid 0) and read-only: the hook account is uid 1000.
func TestCopilotEngineFilesLockedRules(t *testing.T) {
	const me = 1000
	tree := func() map[string]lockTestEntry {
		return map[string]lockTestEntry{
			"/":                     {unix.S_IFDIR | 0o755, 0, false},
			"/opt":                  {unix.S_IFDIR | 0o755, 0, false},
			"/opt/pkg":              {unix.S_IFDIR | 0o755, 0, false},
			"/opt/pkg/copilot":      {unix.S_IFREG | 0o755, 0, false},
			"/opt/pkg/package.json": {unix.S_IFREG | 0o644, 0, false},
		}
	}
	locked := func(fs map[string]lockTestEntry, uid int) bool {
		lstat := func(path string, st *unix.Stat_t) error {
			entry, ok := fs[path]
			if !ok {
				return unix.ENOENT
			}
			*st = unix.Stat_t{}
			setLockTestMode(&st.Mode, entry.mode)
			st.Uid = uint32(entry.uid)
			return nil
		}
		access := func(path string, mode uint32) error {
			if entry, ok := fs[path]; ok && entry.writable {
				return nil
			}
			return errors.New("EACCES")
		}
		return unixEngineFilesLocked(uid, lstat, access, "/opt/pkg/copilot", "/opt/pkg/package.json")
	}
	if !locked(tree(), me) {
		t.Fatal("a root-owned read-only install must be locked")
	}
	for name, change := range map[string]func(map[string]lockTestEntry){
		"manifest owned by the account, read-only": func(fs map[string]lockTestEntry) {
			e := fs["/opt/pkg/package.json"]
			e.uid = me
			fs["/opt/pkg/package.json"] = e
		},
		"ancestor folder owned by the account, read-only": func(fs map[string]lockTestEntry) {
			e := fs["/opt"]
			e.uid = me
			fs["/opt"] = e
		},
		"executable writable through an ACL or group": func(fs map[string]lockTestEntry) {
			e := fs["/opt/pkg/copilot"]
			e.writable = true
			fs["/opt/pkg/copilot"] = e
		},
		"package folder writable, not sticky": func(fs map[string]lockTestEntry) {
			e := fs["/opt/pkg"]
			e.writable = true
			fs["/opt/pkg"] = e
		},
		"ancestor folder writable, not sticky": func(fs map[string]lockTestEntry) {
			e := fs["/opt"]
			e.writable = true
			fs["/opt"] = e
		},
		"package folder a symlink": func(fs map[string]lockTestEntry) {
			fs["/opt/pkg"] = lockTestEntry{unix.S_IFLNK | 0o777, 0, false}
		},
		"manifest missing": func(fs map[string]lockTestEntry) { delete(fs, "/opt/pkg/package.json") },
		"executable a folder": func(fs map[string]lockTestEntry) {
			fs["/opt/pkg/copilot"] = lockTestEntry{unix.S_IFDIR | 0o755, 0, false}
		},
	} {
		fs := tree()
		change(fs)
		if locked(fs, me) {
			t.Errorf("%s: locked, want not locked", name)
		}
	}
	// A sticky world-writable folder (as /tmp) only lets an account rename
	// its own entries: a root-owned entry below it stays locked.
	fs := tree()
	fs["/opt"] = lockTestEntry{unix.S_IFDIR | unix.S_ISVTX | 0o777, 0, true}
	if !locked(fs, me) {
		t.Fatal("a root-owned entry in a sticky folder must stay locked")
	}
	// root can change every file.
	fs = tree()
	for path, e := range fs {
		e.uid = 2
		fs[path] = e
	}
	if !locked(fs, me) || locked(fs, 0) {
		t.Fatal("an install owned by another account must be locked for an ordinary account and never for root")
	}
}
