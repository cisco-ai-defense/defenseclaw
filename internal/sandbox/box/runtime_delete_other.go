//go:build !linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func (r *Runtime) Delete(ctx context.Context, name string, req sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, sandboxapi.Errorf(sandboxapi.CodeBackendUnsupported, "Box Preview is unavailable on this platform")
}
