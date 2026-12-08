// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import "github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"

func init() {
	_ = bounded.Register("fsres.maxLinkDepth", bounded.Depth, int(maxLinkDepth))
}
