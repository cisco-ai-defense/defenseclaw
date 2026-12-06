// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import capbound "github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"

// The link walks count their entries against a bounded.Truncated
// (link_following_walk.go). The bound rule wants every package that imports
// it to run its tests with a misuse panicking, not on the production fallback.
func init() { capbound.PanicOnMisuse(true) }
