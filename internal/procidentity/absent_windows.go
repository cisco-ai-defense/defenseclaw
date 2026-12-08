// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package procidentity

import (
	"errors"

	"golang.org/x/sys/windows"
)

func absent(pid int) bool {
	if uint64(pid) > uint64(^uint32(0)) {
		return false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err == nil {
		windows.CloseHandle(process)
		return false
	}
	return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
}
