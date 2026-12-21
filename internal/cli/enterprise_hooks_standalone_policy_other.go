// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"context"
	"io"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
)

// The Windows standalone guardian steps have no equivalent in the shared
// reconcile on other platforms (the standalone Unix guardian has its own),
// except the watch loop's tamper check.

// macOS Secure Client uses the shared reconcile to repair its Cowork policy.
var enterpriseHookUnixPlatformPrepare = func() error { return nil }

func enterpriseHookStandalonePlatformPrepare(io.Writer) error {
	return enterpriseHookUnixPlatformPrepare()
}

// enterpriseHookStandalonePlatformClearStaleOffRoster has no equivalent
// outside the Windows standalone guardian.
func enterpriseHookStandalonePlatformClearStaleOffRoster(io.Writer) {}

// enterpriseHookStandalonePlatformWatch checks, for the life of the watch
// loop, for a missing hook binary or a changed machine-policy drop-in.
func enterpriseHookStandalonePlatformWatch(ctx context.Context, stderr io.Writer) {
	go watchUnixStandaloneTamper(ctx, stderr)
}

func enterpriseHookStandalonePlatformFinish(context.Context, io.Writer, []enterpriseHookReconcileRow, time.Time) {
}

func enterpriseHookStandalonePlatformRevokeUsers(context.Context, io.Writer, enterprisehooks.Manifest) error {
	return nil
}
