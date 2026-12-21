//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"log/slog"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// emergencyStopStore is the managed Linux Emergency Stop store, read only:
// the helper never writes state.json or the latch (root's CLI does). Its
// reads carry the managed trust checks; an untrusted or corrupt store loads
// as invalid, which the kernel layer reports and does not enforce (the
// gateway denies globally).
func emergencyStopStore(layout managed.StandaloneLayout) emergencystop.Store {
	if layout.EmergencyStopDir == "" {
		return nil
	}
	return emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout: emergencystop.ManagedLayout(
			layout.EmergencyStopDir,
			layout.EmergencyStopLockPath,
			layout.EmergencyStopLatchPath,
			layout.EmergencyStopContainedPath,
			layout.GuardianAuthDir,
		),
		TrustCheck: managed.ValidateTrustedFilePath,
	})
}

// kernelEmergencySource is the kernel layer's source for layout, or nil when
// emergency_stop.layers.kernel is off: the lifecycle renders
// DEFENSECLAW_EMERGENCY_STOP_KERNEL_LAYER=off into the helper's drop-in (the
// helper never reads config.yaml). A nil source loads no emergency policy,
// and the controller's first pass retires any an earlier run recorded, even
// while the store stays engaged.
func kernelEmergencySource(lookup func(string) (string, bool), layout managed.StandaloneLayout, logger *slog.Logger) kernelpolicy.EmergencySource {
	if kernelpolicy.EmergencyKernelLayerOff(lookup) {
		if logger != nil {
			logger.Info("emergency stop kernel layer is off (emergency_stop.layers.kernel); retiring any emergency policy an earlier run loaded")
		}
		return nil
	}
	return emergencyStopSource(emergencyStopStore(layout), logger)
}

// emergencyStopSource is the kernel layer's view of the store, read on every
// pass and poke. A missing state.json and latch (disengaged) is two failed
// lstat calls.
func emergencyStopSource(store emergencystop.Store, logger *slog.Logger) kernelpolicy.EmergencySource {
	if store == nil {
		return nil
	}
	var mu sync.Mutex
	lastInvalid := ""
	return func(now time.Time) kernelpolicy.EmergencyDemand {
		snap, status := emergencystop.LoadSnapshot(store, now)
		mu.Lock()
		if status.InvalidReason != lastInvalid {
			lastInvalid = status.InvalidReason
			if lastInvalid != "" && logger != nil {
				logger.Warn("emergency stop store is invalid; the gateway denies globally and the kernel layer does not apply",
					"reason", lastInvalid)
			}
		}
		mu.Unlock()
		return kernelpolicy.EmergencyDemandFromSnapshot(snap, now)
	}
}

// emergencyOwnBinaries are DefenseClaw's executables the emergency policy
// always lets run: the managed binary directory and the package's command
// links.
func emergencyOwnBinaries(binDir string) []string {
	return kernelpolicy.EmergencyOwnBinaries(nil, binDir, "/usr/bin", "/usr/local/bin")
}
