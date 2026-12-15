// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cmidbroker

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestClientProviderInvalidationDoesNotWaitForBrokerAndReadHonorsDeadline(t *testing.T) {
	provider := &ClientProvider{operations: make(chan struct{}, 1)}
	provider.operations <- struct{}{}
	provider.Invalidate()
	if !provider.pendingInvalidate.Load() {
		t.Fatal("invalidation was not queued")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := provider.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("token waiting for the broker slot returned %v", err)
	}
	if !provider.pendingInvalidate.Load() {
		t.Fatal("a timed-out caller lost the pending invalidation")
	}
}
