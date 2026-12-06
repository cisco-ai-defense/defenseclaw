//go:build !linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
)

func stopBoxScope(context.Context, string, string, string) error {
	return errors.New("box runtime: a delegated cgroup v2 is required on this host")
}
