// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"runtime"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func standaloneLayoutForRuntime() (managed.StandaloneLayout, error) {
	return managed.StandaloneLayoutFor(runtime.GOOS)
}
