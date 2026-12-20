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

//go:build windows

package latch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

func readRegularNoFollow(path string, lstatInfo os.FileInfo, _ bool) ([]byte, error) {
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
		return nil, errors.New("latch: must be a regular non-symlink file")
	}
	// Open the file itself, never what a reparse point names
	// (FILE_FLAG_OPEN_REPARSE_POINT), and judge the handle that was opened:
	// a junction or symlink swapped in after the Lstat cannot redirect the
	// read. Standard library only (this package stays lean for hooks).
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("latch: open: %w", err)
	}
	handle, err := syscall.CreateFile(
		name,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("latch: open: %w", err)
	}
	f := os.NewFile(uintptr(handle), path)
	if f == nil {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("latch: open: wrap file handle")
	}
	defer func() { _ = f.Close() }()
	var byHandle syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &byHandle); err != nil {
		return nil, fmt.Errorf("latch: file information: %w", err)
	}
	if byHandle.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, errors.New("latch: reparse point rejected")
	}

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("latch: stat: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("latch: open target is not a regular file")
	}
	if info.Size() > MaxBytes {
		return nil, fmt.Errorf("latch: size %d exceeds %d", info.Size(), MaxBytes)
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
