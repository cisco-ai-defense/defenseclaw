// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package procidentity

import (
	"errors"

	"golang.org/x/sys/unix"
)

func absent(pid int) bool {
	return errors.Is(unix.Kill(pid, 0), unix.ESRCH)
}
