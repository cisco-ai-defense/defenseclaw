// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// GAP-2354: `setup remove cursor` left the empty ~/.cursor/skills and
// ~/.cursor/plugins/local folders the install watcher had created. They go
// with the connector; a folder with content, one a remaining connector still
// watches and an unrecorded folder stay.
func TestRemoveWatcherCreatedDirsForRemovesEmptyRecordedFolders(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".defenseclaw")
	cursor := filepath.Join(home, ".cursor")
	skills := filepath.Join(cursor, "skills")
	local := filepath.Join(cursor, "plugins", "local")
	shared := filepath.Join(home, ".claude", "skills")
	used := filepath.Join(home, ".agents", "skills")
	mine := filepath.Join(home, ".mine", "skills")
	for _, dir := range []string{skills, local, shared, used, mine} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(used, "own"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	recorded := []string{cursor, skills, filepath.Dir(local), local, shared, used}
	if err := recordCreatedDirs(filepath.Join(dataDir, watcherCreatedDirsFile), recorded); err != nil {
		t.Fatal(err)
	}
	removed := []string{skills, local, shared, used, mine}
	keep := []string{shared}
	if err := WithUserHomeDir(home, func() error {
		RemoveWatcherCreatedDirsFor(dataDir, removed, keep)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{skills, local, filepath.Dir(local), cursor} {
		if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s stays after the connector was removed: %v", gone, err)
		}
	}
	for _, stays := range []string{shared, used, mine} {
		if _, err := os.Lstat(stays); err != nil {
			t.Fatalf("%s went: %v", stays, err)
		}
	}
	got := readWatcherCreatedDirs(filepath.Join(dataDir, watcherCreatedDirsFile)).Dirs
	if !slices.Equal(got, []string{used, shared}) && !slices.Equal(got, []string{shared, used}) {
		t.Fatalf("created-folder list = %v, want the shared and the used folder", got)
	}
}
