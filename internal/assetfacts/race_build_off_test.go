// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package assetfacts

// raceBuild says the tests run with the race detector, which makes timing
// guards meaningless.
const raceBuild = false
