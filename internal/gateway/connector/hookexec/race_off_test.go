// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !race && !windows

package hookexec

// raceBuild reports a test binary built with the race detector, whose scans
// use several times the CPU of a plain build.
const raceBuild = false
