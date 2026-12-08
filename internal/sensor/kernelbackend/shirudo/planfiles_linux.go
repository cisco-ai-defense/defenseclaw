//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// anchorFilesystems report the kernel's own device and inode in stat, so a
// planned identity is what the shield's exec check reads. Others are
// refused: btrfs reports a subvolume's device, overlayfs may report the
// layer's, and an unknown filesystem may do either.
var anchorFilesystems = map[int64]string{
	unix.EXT4_SUPER_MAGIC: "ext4",
	unix.XFS_SUPER_MAGIC:  "xfs",
	unix.TMPFS_MAGIC:      "tmpfs",
}

// HostFiles reads this host: lstat and statfs for identities, and
// /proc/self/mountinfo plus a device change for mount roots.
func HostFiles() PlanFiles { return &hostFiles{} }

type hostFiles struct {
	once   sync.Once
	mounts map[string]bool
	err    error
}

func (*hostFiles) Identity(path string) (FileID, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return FileID{}, fmt.Errorf("stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return FileID{}, fmt.Errorf("%s is not a regular file", path)
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(path, &sfs); err != nil {
		return FileID{}, fmt.Errorf("statfs %s: %w", path, err)
	}
	if _, ok := anchorFilesystems[int64(sfs.Type)]; !ok {
		return FileID{}, fmt.Errorf("%s is on a filesystem (type %#x) whose stat may not report the kernel's device and inode;"+
			" the shield anchors agents on ext4, xfs and tmpfs only", path, uint64(sfs.Type))
	}
	dev, err := KernelDev(uint64(st.Dev))
	if err != nil {
		return FileID{}, err
	}
	return FileID{Dev: dev, Ino: uint64(st.Ino)}, nil
}

func (h *hostFiles) MountRoot(path string) (bool, error) {
	h.once.Do(func() { h.mounts, h.err = readMountPoints("/proc/self/mountinfo") })
	if h.err != nil {
		return false, h.err
	}
	path = filepath.Clean(path)
	if h.mounts[path] {
		return true, nil
	}
	var st, parent unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if err := unix.Stat(filepath.Dir(path), &parent); err != nil {
		return false, fmt.Errorf("stat %s: %w", filepath.Dir(path), err)
	}
	return st.Dev != parent.Dev, nil
}

// readMountPoints lists every mount point of this mount namespace.
func readMountPoints(file string) (map[string]bool, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("read the mount table: %w", err)
	}
	defer f.Close()
	points := map[string]bool{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		// id parent major:minor root mount-point options ...
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			return nil, fmt.Errorf("read the mount table: short line %q", scanner.Text())
		}
		points[unescapeMountinfo(fields[4])] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the mount table: %w", err)
	}
	return points, nil
}

// unescapeMountinfo undoes the kernel's octal escapes (\040 for a space).
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
