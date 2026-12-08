// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// `setup remove` leaves no empty folder that setup created for the connector:
// Cursor's local plugin and Codex skill folders, OpenCode's plugin folder and
// Antigravity's own skills folder were left behind, because the removal read
// only the folders the agentpaths table lists.
func TestRemovedConnectorTakesItsEmptyCreatedFoldersBack(t *testing.T) {
	for _, tc := range []struct {
		connector string
		created   []string
	}{
		{"cursor", []string{".cursor/skills", ".cursor/plugins/local", ".codex/skills"}},
		{"opencode", []string{".config/opencode/skills", ".config/opencode/plugin"}},
		{"antigravity", []string{".gemini/antigravity-cli/skills", ".gemini/antigravity-cli/plugins"}},
	} {
		t.Run(tc.connector, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("OPENCODE_CONFIG_DIR", "")
			dataDir := filepath.Join(home, ".defenseclaw")
			var dirs []string
			for _, rel := range tc.created {
				dir := filepath.Join(home, filepath.FromSlash(rel))
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				dirs = append(dirs, dir)
			}
			s := &Sidecar{cfg: &config.Config{DataDir: dataDir}}
			if err := connector.WithUserHomeDir(home, func() error {
				if err := connector.RecordWatcherCreatedDirs(dataDir, dirs); err != nil {
					return err
				}
				s.removeCreatedDirsOfRemoved(nil, []string{tc.connector}, nil, nil)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, dir := range dirs {
				if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s stays after setup remove %s: %v", dir, tc.connector, err)
				}
			}
		})
	}
}

// A folder a remaining connector still watches stays: Codex keeps ~/.codex/skills
// when Cursor goes.
func TestRemovedConnectorKeepsAFolderARemainingOneWatches(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "")
	dataDir := filepath.Join(home, ".defenseclaw")
	shared := filepath.Join(home, ".codex", "skills")
	own := filepath.Join(home, ".cursor", "skills")
	for _, dir := range []string{shared, own} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := &Sidecar{cfg: &config.Config{DataDir: dataDir}}
	if err := connector.WithUserHomeDir(home, func() error {
		if err := connector.RecordWatcherCreatedDirs(dataDir, []string{shared, own}); err != nil {
			return err
		}
		s.removeCreatedDirsOfRemoved(nil, []string{"cursor", "codex"}, []string{"codex"}, nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(shared); err != nil {
		t.Errorf("the folder codex still watches went: %v", err)
	}
	if _, err := os.Lstat(own); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cursor's own folder stays: %v", err)
	}
}
