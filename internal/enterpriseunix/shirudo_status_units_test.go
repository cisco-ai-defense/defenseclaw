//go:build linux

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

package enterpriseunix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
)

const (
	statusService = "defenseclaw-shirudo-status.service"
	statusTimer   = "defenseclaw-shirudo-status.timer"
)

func TestShirudoStatusUnitsFollowBackendLifecycle(t *testing.T) {
	for _, change := range []string{"backend change", "disable", "uninstall"} {
		t.Run(change, func(t *testing.T) {
			h := newTestHost(t, "linux")
			file := func(name string) string { return h.env.P(filepath.Join("/etc/systemd/system", name)) }
			install := h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"),
				ConfigFile: kernelTestConfig(t, h, "    mode: observe\n    backend: shirudo\n", true)})
			requireOK(t, install)
			for _, name := range []string{statusService, statusTimer} {
				if _, err := os.Stat(file(name)); err != nil {
					t.Fatalf("%s not installed: %v", name, err)
				}
			}
			unit, err := os.ReadFile(file(statusService))
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []string{
				"ConditionPathExists=/run/shirudo/runtime/usr/bin/shirudo\n",
				"Type=oneshot\n", "User=root\n", "Group=root\n",
				"StateDirectory=defenseclaw-sensor\n", "StateDirectoryMode=0700\n", "UMask=0077\n",
				"PrivateNetwork=true\n", "IPAddressDeny=any\n",
			} {
				if !strings.Contains(string(unit), line) {
					t.Fatalf("rendered status unit lacks %q", line)
				}
			}
			for _, line := range []string{"SystemCallFilter=", "RestrictAddressFamilies="} {
				if strings.Contains(string(unit), line) {
					t.Fatalf("rendered status unit applies seccomp with %q", line)
				}
			}
			if !h.services.enabled[statusTimer] {
				t.Fatal("status timer was not enabled")
			}
			switch change {
			case "backend change":
				requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: kernelTestConfig(t, h, "    mode: observe\n    backend: native\n", true)}))
			case "disable":
				requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: kernelTestConfig(t, h, "    mode: off\n    backend: shirudo\n", true)}))
			case "uninstall":
				requireOK(t, h.run(Options{Action: ActionUninstall}))
			}
			for _, name := range []string{statusService, statusTimer} {
				if _, err := os.Stat(file(name)); !os.IsNotExist(err) {
					t.Fatalf("%s remains after %s: %v", name, change, err)
				}
			}
			if h.services.enabled[statusTimer] {
				t.Fatalf("status timer enabled after %s", change)
			}
		})
	}
}

func TestAutoShirudoInstallsStatusTimerOnlyOnEnforcingHost(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "enforcing"}[enforcing], func(t *testing.T) {
			h := newTestHost(t, "linux")
			h.env.ShirudoStatus = func(context.Context) (shirudo.Status, error) {
				return shirudo.Status{Schema: 1, Verdict: shirudo.VerdictOK, IsTarget: enforcing, LSMAttached: enforcing}, nil
			}
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"),
				ConfigFile: kernelTestConfig(t, h, "    mode: observe\n    backend: auto\n", true)}))
			if got := h.services.enabled[statusTimer]; got != enforcing {
				t.Fatalf("timer enabled=%v, enforcing=%v", got, enforcing)
			}
		})
	}
}

func TestPackageShirudoStatusUnitsAreConditional(t *testing.T) {
	h := packageHost(t, "1.0.0")
	config := kernelTestConfig(t, h, "    mode: observe\n    backend: shirudo\n", true)
	requireOK(t, h.run(Options{Action: ActionInstall, FromPackage: true, ConfigFile: config}))
	for _, name := range []string{statusService, statusTimer} {
		if _, err := os.Stat(h.env.P(filepath.Join("/etc/systemd/system", name))); err != nil {
			t.Fatalf("package Shirudo unit %s: %v", name, err)
		}
		if _, err := os.Stat(h.env.P(filepath.Join("/usr/lib/systemd/system", name))); !os.IsNotExist(err) {
			t.Fatalf("package installed optional unit unconditionally: %s, %v", name, err)
		}
	}
	requireOK(t, h.run(Options{Action: ActionEnsure, FromPackage: true, ConfigFile: kernelTestConfig(t, h, "    mode: observe\n    backend: native\n", true)}))
	for _, name := range []string{statusService, statusTimer} {
		if _, err := os.Stat(h.env.P(filepath.Join("/etc/systemd/system", name))); !os.IsNotExist(err) {
			t.Fatalf("package Shirudo unit remains after switch: %s, %v", name, err)
		}
	}
}
