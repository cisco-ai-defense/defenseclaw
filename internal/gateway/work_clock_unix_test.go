// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import "time"

// workProcessCPU is the CPU time this process has used (processCPUTime), and
// false where it cannot be read.
func workProcessCPU() (time.Duration, bool) {
	d := processCPUTime()
	return d, d > 0
}
