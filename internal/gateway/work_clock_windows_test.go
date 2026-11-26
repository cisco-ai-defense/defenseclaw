// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import "time"

// workProcessCPU is not read on Windows: a work clock there is the wall clock.
func workProcessCPU() (time.Duration, bool) { return 0, false }
