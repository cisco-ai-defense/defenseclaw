// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"testing"
)

func TestOpenShellDoesNotStartWithStaleDockerServiceGroup(t *testing.T) {
	r := newOpenShellRig(t, "linux")
	r.o.serviceDockerGroupMissing = func() bool { return true }
	_, err := r.o.ensureRunning(context.Background(), 17670, "")
	if err == nil || !strings.Contains(err.Error(), "docker group") {
		t.Fatalf("ensureRunning = %v", err)
	}
	if len(r.commands) != 0 {
		t.Fatalf("stale manager ran commands: %v", r.commands)
	}
}
