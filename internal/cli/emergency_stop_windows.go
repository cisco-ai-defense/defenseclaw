//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"os/user"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func defaultEmergencyStopManagedHost() bool {
	if bundleManagedDevice() {
		return true
	}
	if _, present := hookcli.ManagedHostWindowsStandalone(); present {
		return true
	}
	return bundleDeviceRecordUnreadable()
}

func managedContainLedgerPublish() func(string) error {
	serviceSID := managed.WindowsServiceSIDString(managed.StandaloneWindowsGatewaySvc)
	sddl := windowsConfigFileSDDL(serviceSID)
	return func(tmpPath string) error {
		return applyWindowsBundleSDDL(tmpPath, sddl)
	}
}

func resolveManagedEmergencyStopStore() (emergencystop.Store, string, error) {
	layout, err := hookcli.WindowsManagedLayout.Standalone()
	if err != nil {
		return nil, "", err
	}
	serviceSID := managed.WindowsServiceSIDString(managed.StandaloneWindowsGatewaySvc)
	esLayout := emergencystop.ManagedLayout(
		layout.EmergencyStopDir,
		layout.EmergencyStopLockPath,
		layout.EmergencyStopLatchPath,
		layout.EmergencyStopContainedPath,
		layout.GuardianAuthDir,
	)
	// Reads of state.json and the latch carry the gateway's managed trust
	// check, so the CLI never acts on state a standard user could write.
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout:     esLayout,
		TrustCheck: emergencyStopManagedStoreTrustFn,
		EnsureDir: func(dir string, isSecret bool) error {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			if isSecret {
				return applyWindowsBundleSDDL(dir, windowsBundlePrivateSDDL())
			}
			return applyWindowsBundleSDDL(dir, windowsBundleVersionSDDL(serviceSID, true))
		},
		Publish: func(tmpPath string, isPublicLatch bool) error {
			if isPublicLatch {
				return applyWindowsBundleSDDL(tmpPath, windowsBundleReceiptSDDL(serviceSID))
			}
			return applyWindowsBundleSDDL(tmpPath, windowsConfigFileSDDL(serviceSID))
		},
	})
	return store, filepath.Join(layout.DataDir, config.DefaultAuditDBName), nil
}

func resolvePlatformUserID(username string) (uid, sid string) {
	if u, err := user.Lookup(username); err == nil && u.Uid != "" {
		return "", u.Uid
	}
	return "", ""
}

// defaultEmergencyStopManagedLatch returns the standalone managed Windows
// outage latch path and ACL trust check.
func defaultEmergencyStopManagedLatch() (string, latch.Options) {
	layout, err := hookcli.WindowsManagedLayout.Standalone()
	if err != nil {
		return "", latch.Options{}
	}
	return layout.EmergencyStopLatchPath, latch.Options{
		TrustCheck: func(p string) error { return managed.ValidateTrustedFilePath(p, "emergency-stop latch") },
	}
}
