// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package latch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

func readRegularNoFollow(path string, lstatInfo os.FileInfo, requireTrustedOwner bool) ([]byte, error) {
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
		return nil, errors.New("latch: must be a regular non-symlink file")
	}
	// O_NONBLOCK: a FIFO swapped in after the Lstat opens at once (and is
	// refused below) instead of hanging the hook until a writer appears.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("latch: open: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("latch: fstat: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("latch: open target is not a regular file")
	}
	if info.Size() > MaxBytes {
		return nil, fmt.Errorf("latch: size %d exceeds %d", info.Size(), MaxBytes)
	}
	if requireTrustedOwner {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("latch: cannot verify file owner")
		}
		if st.Uid != 0 {
			return nil, fmt.Errorf("latch: untrusted owner uid %d", st.Uid)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("latch: writable by group or others (%04o)", info.Mode().Perm())
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("latch: read: %w", err)
	}
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("latch: exceeds %d bytes", MaxBytes)
	}
	return raw, nil
}
