//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"os"
	"syscall"
)

func boxRenderedOwner(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("box rendered path owner changed")
	}
	if directory && (!info.IsDir() || info.Mode().Perm() != 0o700) ||
		!directory && (!info.Mode().IsRegular() || info.Mode().Perm() != 0o600) {
		return errors.New("box rendered path mode changed")
	}
	return nil
}
