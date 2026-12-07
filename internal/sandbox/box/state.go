// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// DowngradeState lists Box names that must be removed before a release that
// cannot read Box records is installed. Unknown is true if any state cannot
// be attributed to a trusted record, including an incomplete Box directory.
// Callers must refuse the downgrade when either names or unknown is set.
func DowngradeState(dataDir, boxRoot string) (names []string, unknown bool) {
	var err error
	dataDir, err = physicalStatePath(dataDir)
	if err != nil {
		return nil, true
	}
	if boxRoot != "" {
		boxRoot, err = physicalStatePath(boxRoot)
		if err != nil {
			return nil, true
		}
	}
	defaultRoot := filepath.Join(dataDir, "sandbox", "box")
	if NoSandboxState(dataDir, "") && (boxRoot == "" || boxRoot == defaultRoot || NoSandboxState(dataDir, boxRoot)) {
		return nil, false
	}
	if boxRoot == "" {
		boxRoot = defaultRoot
	}
	if !filepath.IsAbs(dataDir) || filepath.Clean(dataDir) != dataDir ||
		!filepath.IsAbs(boxRoot) || filepath.Clean(boxRoot) != boxRoot {
		return nil, true
	}
	store := newRecordStore(dataDir)
	loaded := store.loadAll()
	if loaded.unavailable {
		return nil, true
	}
	known := map[string]bool{}
	ids := map[string]bool{}
	for _, rec := range loaded.records {
		known[rec.Name] = true
		ids[rec.ID] = true
	}
	for name := range loaded.failedNames {
		known[name] = true
		unknown = true
	}
	for name := range known {
		names = append(names, name)
	}
	slices.Sort(names)
	entries, err := os.ReadDir(store.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		unknown = true
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !known[name] {
			unknown = true
		}
	}
	roots := []string{defaultRoot}
	if boxRoot != defaultRoot {
		roots = append(roots, boxRoot)
	}
	for _, root := range roots {
		if !noLinkedComponents(root) {
			unknown = true
			continue
		}
		entries, err := os.ReadDir(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || safefile.ValidatePrivateDirectory(root) != nil {
			unknown = true
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() || !ids[entry.Name()] {
				unknown = true
			}
		}
	}
	return names, unknown
}

// Resolve existing ancestors of a state root while preserving an absent
// suffix. Ordinary data directories can live below a system symlink (for
// example /var on macOS); the inventory must inspect their physical target.
func physicalStatePath(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("box state: a clean absolute path is required")
	}
	var missing []string
	for {
		physical, err := winpath.EvalLinks(path)
		if err == nil {
			return filepath.Join(append([]string{physical}, missing...)...), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", err
		}
		missing = append([]string{filepath.Base(path)}, missing...)
		path = parent
	}
}

// NoSandboxState answers whether the Box name index and the configured Box
// root are both absent or empty. An unreadable or unexpected path is never
// evidence of absence, including a link to an empty directory.
func NoSandboxState(dataDir, boxRoot string) bool {
	if boxRoot == "" {
		boxRoot = filepath.Join(dataDir, "sandbox", "box")
	}
	if !filepath.IsAbs(dataDir) || !filepath.IsAbs(boxRoot) ||
		filepath.Clean(dataDir) != dataDir || filepath.Clean(boxRoot) != boxRoot {
		return false
	}
	for _, dir := range []string{dataDir, filepath.Join(dataDir, "sandbox")} {
		if !noLinkedComponents(dir) {
			return false
		}
	}
	for _, dir := range []string{newRecordStore(dataDir).dir, boxRoot} {
		if !noLinkedComponents(dir) {
			return false
		}
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return false
		}
		if safefile.ValidatePrivateDirectory(dir) != nil {
			return false
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			return false
		}
	}
	return true
}

func noLinkedComponents(path string) bool {
	for {
		info, err := os.Lstat(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return true
		}
		path = parent
	}
}
