// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package procidentity

// Absent reports only a process that the operating system confirms does not
// exist. An unreadable process is unknown, so callers must not treat it as
// absent.
func Absent(pid int) bool {
	if pid <= 0 {
		return false
	}
	return absent(pid)
}
