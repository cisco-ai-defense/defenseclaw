// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build race

package kit

// Under -race, Go's race detector slows shell parsing by ~5-10x; scale the
// search-read deadline only in race builds while keeping searchReadsWithin
// at 10ms in production builds (GAP-2766).
const searchReadsBudget = 10 * searchReadsWithin
