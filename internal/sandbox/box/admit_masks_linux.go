//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import "github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"

// boxMaskState is carried from the host scan into the Linux Box renderer.
type boxMaskState struct {
	masked []workspace.MaskedPath
}
