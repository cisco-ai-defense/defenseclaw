// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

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
