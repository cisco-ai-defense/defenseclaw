//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// emergency_stop.layers.kernel: off reaches the helper through its drop-in
// and leaves the kernel layer without a source; anything else keeps it.
func TestKernelEmergencySourceHonorsKernelLayerOff(t *testing.T) {
	dir := t.TempDir()
	esDir := filepath.Join(dir, "emergency-stop")
	layout := managed.StandaloneLayout{
		EmergencyStopDir:           esDir,
		EmergencyStopLockPath:      filepath.Join(dir, "emergency-stop.lock"),
		EmergencyStopLatchPath:     filepath.Join(dir, "emergency-stop-latch"),
		EmergencyStopContainedPath: filepath.Join(esDir, "contained.json"),
		GuardianAuthDir:            filepath.Join(dir, "guardian"),
	}
	env := func(value string) func(string) (string, bool) {
		return func(name string) (string, bool) {
			if name == kernelpolicy.EnvEmergencyStopKernelLayer && value != "" {
				return value, true
			}
			return "", false
		}
	}
	if src := kernelEmergencySource(env("off"), layout, nil); src != nil {
		t.Fatal("layers.kernel off must leave the kernel layer without a source")
	}
	for _, value := range []string{"", "auto", "bogus"} {
		src := kernelEmergencySource(env(value), layout, nil)
		if src == nil {
			t.Fatalf("value %q: the kernel layer lost its source", value)
		}
		if d := src(time.Now()); d.Engaged || d.Active() {
			t.Fatalf("value %q: an empty store must be disengaged, got %+v", value, d)
		}
	}
	if kernelEmergencySource(env(""), managed.StandaloneLayout{}, nil) != nil {
		t.Fatal("no layout is still no layer")
	}
}
