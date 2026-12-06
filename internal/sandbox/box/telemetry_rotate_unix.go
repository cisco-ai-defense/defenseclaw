// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// syncTelemetryArchiveDirectory proves the archive still has a private,
// no-follow directory entry for this held inode, then durably publishes
// that entry before rotation can truncate the source.
func syncTelemetryArchiveDirectory(archive telemetryFile) error {
	path := archive.Name()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("box telemetry: archive needs a clean absolute path")
	}
	dir, err := safefile.OpenDirectoryNoFollow(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	dirInfo, err := dir.Stat()
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() || dirInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("box telemetry: archive directory has public access (mode %04o)", dirInfo.Mode().Perm())
	}
	owner, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("box telemetry: archive directory owner metadata is unavailable")
	}
	if owner.Uid != uint32(os.Geteuid()) {
		return errors.New("box telemetry: archive directory belongs to another user")
	}
	child, err := safefile.OpenRegularChildNoFollow(dir, filepath.Base(path))
	if err != nil {
		return err
	}
	defer child.Close()
	childInfo, err := child.Stat()
	if err != nil {
		return err
	}
	archiveInfo, err := archive.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(childInfo, archiveInfo) || !childInfo.Mode().IsRegular() || childInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("box telemetry: archive entry changed before directory sync")
	}
	return dir.Sync()
}
