//go:build !windows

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
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

func defaultEmergencyStopManagedHost() bool {
	return bundleManagedDevice()
}

func managedContainLedgerPublish() func(string) error {
	return nil
}

func resolveManagedEmergencyStopStore() (emergencystop.Store, string, error) {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return nil, "", err
	}
	return newManagedEmergencyStopFileStore(layout), filepath.Join(layout.DataDir, config.DefaultAuditDBName), nil
}

// defaultEmergencyStopManagedLatch returns the standalone managed Unix outage
// latch path and root-owner trust rule.
func defaultEmergencyStopManagedLatch() (string, latch.Options) {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return "", latch.Options{}
	}
	return layout.EmergencyStopLatchPath, latch.Options{RequireTrustedOwner: true}
}

// newManagedEmergencyStopFileStore is the root CLI's store of a standalone
// managed layout. Its reads of state.json and the latch carry the same
// managed trust check as the gateway's and the sensor helper's, so the CLI
// never acts on state a standard user could have written or swapped.
func newManagedEmergencyStopFileStore(layout managed.StandaloneLayout) emergencystop.Store {
	serviceGID := lookupUnixServiceGID(layout.ServiceGroup, layout.ServiceUser)
	esLayout := emergencystop.ManagedLayout(
		layout.EmergencyStopDir,
		layout.EmergencyStopLockPath,
		layout.EmergencyStopLatchPath,
		layout.EmergencyStopContainedPath,
		layout.GuardianAuthDir,
	)
	return emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout:     esLayout,
		TrustCheck: emergencyStopManagedStoreTrustFn,
		EnsureDir: func(dir string, isSecret bool) error {
			mode := os.FileMode(0o750)
			gid := serviceGID
			if isSecret {
				mode = 0o700
				gid = 0
			}
			if err := os.MkdirAll(dir, mode); err != nil {
				return err
			}
			if os.Geteuid() == 0 {
				if gid >= 0 {
					_ = os.Chown(dir, 0, gid)
				}
				_ = os.Chmod(dir, mode)
			}
			return nil
		},
		Publish: func(tmpPath string, isPublicLatch bool) error {
			if isPublicLatch {
				if err := os.Chmod(tmpPath, 0o644); err != nil {
					return err
				}
				if os.Geteuid() == 0 {
					_ = os.Chown(tmpPath, 0, 0)
				}
				return nil
			}
			if err := os.Chmod(tmpPath, 0o640); err != nil {
				return err
			}
			if os.Geteuid() == 0 && serviceGID >= 0 {
				if err := os.Chown(tmpPath, 0, serviceGID); err != nil {
					return fmt.Errorf("chown emergency-stop state to root:%s: %w", layout.ServiceGroup, err)
				}
			}
			return nil
		},
	})
}

func lookupUnixServiceGID(groupName, userName string) int {
	if groupName != "" {
		if g, err := user.LookupGroup(groupName); err == nil {
			if gid, perr := strconv.Atoi(g.Gid); perr == nil {
				return gid
			}
		}
	}
	if userName != "" {
		if u, err := user.Lookup(userName); err == nil {
			if gid, perr := strconv.Atoi(u.Gid); perr == nil {
				return gid
			}
		}
	}
	return -1
}

func resolvePlatformUserID(username string) (uid, sid string) {
	name := strings.TrimSpace(username)
	if name == "" {
		return "", ""
	}
	// Resolve through NSS / SSSD / OpenDirectory first so directory accounts
	// (e.g. user@domain) pin their numeric UID even when built with CGO_ENABLED=0.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if acc, err := unixidentity.LookupAccountSpelling(
		unixidentity.Default(ctx), name, unixidentity.DirectoryFactsFunc(ctx),
	); err == nil && acc.UID >= 0 {
		return strconv.Itoa(acc.UID), ""
	}
	if u, err := user.Lookup(name); err == nil && u.Uid != "" {
		return u.Uid, ""
	}
	return "", ""
}
