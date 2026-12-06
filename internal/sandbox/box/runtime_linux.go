//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import "context"

type Runtime struct {
	runtimeCore
	// Nil uses the production pin verifier and delegated scope starter.
	boxPinVerifier func(string, string, string, string) error
	scopeStarter   func(context.Context, string, string, []string) (string, <-chan error, error)
}
