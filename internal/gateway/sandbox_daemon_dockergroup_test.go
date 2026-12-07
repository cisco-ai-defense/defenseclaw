// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"context"
	"errors"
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

func TestOpenShellBusyRefusalNamesAccountHoldingSlot(t *testing.T) {
	r := newOpenShellRig(t, "linux")
	r.holder = func(int) int { return 5002 }
	cfg := "/etc/defenseclaw/openshell-gateway.yaml"
	r.o.hostProcs = func(context.Context) (string, error) {
		return "5002 4242 /usr/bin/openshell-gateway --config " + cfg + "\n", nil
	}
	old := sandboxAccountNow
	sandboxAccountNow = func(int) (string, error) { return "sandbox-holder", nil }
	t.Cleanup(func() { sandboxAccountNow = old })
	_, err := r.o.ensureRunning(context.Background(), 17670, cfg)
	if err == nil || !strings.Contains(err.Error(), "sandbox-holder") ||
		!strings.Contains(err.Error(), "stop their sandboxes") ||
		!strings.Contains(err.Error(), "use another host") {
		t.Fatalf("busy refusal = %v", err)
	}
	sandboxAccountNow = func(int) (string, error) { return "", errors.New("directory unavailable") }
	_, err = r.o.ensureRunning(context.Background(), 17670, cfg)
	if err == nil || !strings.Contains(err.Error(), "uid 5002") ||
		!strings.Contains(err.Error(), "stop their sandboxes") {
		t.Fatalf("busy refusal without account lookup = %v", err)
	}
}
