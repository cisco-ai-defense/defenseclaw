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

package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxDoctorReadyRequiresRegisteredRuntime(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	if !cfg.Sandbox.Enabled {
		t.Fatal("default sandbox unexpectedly disabled")
	}
	if got := sandboxapi.SetUpBackends(cfg); len(got) != 1 || got[0] != sandboxbackend.OpenShell {
		t.Fatalf("pre-runtime setup list = %v", got)
	}
	if boxDoctorReady(true, cfg, sandboxapi.SetUpBackends(cfg)) {
		t.Fatal("healthy host claimed ready with no registered Box runtime")
	}
	if !boxDoctorReady(true, cfg, []string{sandboxbackend.OpenShell, sandboxbackend.Box}) {
		t.Fatal("healthy host with registered Box runtime was not ready")
	}
	if boxDoctorReady(false, cfg, []string{sandboxbackend.Box}) {
		t.Fatal("failed host checks claimed ready")
	}
	cfg.Sandbox.Enabled = false
	if boxDoctorReady(true, cfg, []string{sandboxbackend.Box}) {
		t.Fatal("disabled sandbox claimed ready")
	}
}

func TestBoxDoctorRefusesMissingBinaryWithoutOpenShellProbe(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	runner := &boxProbeRunner{version: "openshell 0.1.9\n"}
	a, out := boxProbeApp(cfg, "linux", "amd64", runner, true)
	if _, err := a.UseBackend("box"); err != nil {
		t.Fatal(err)
	}
	if err := a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON}); err == nil {
		t.Fatal("doctor accepted missing Box binary")
	}
	var report boxDoctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Backend != "box" || report.Ready || len(runner.cmds) != 0 {
		t.Fatalf("Box doctor ran another backend or claimed ready: %+v, commands=%d", report, len(runner.cmds))
	}
	for _, id := range []string{"box-platform", "box-binary", "box-pin", "box-userns"} {
		found := false
		for _, c := range report.Checks {
			found = found || c.ID == id
		}
		if !found {
			t.Errorf("missing Box doctor check %s", id)
		}
	}
}

func TestBoxDoctorWindowsRefusalSkipsLinuxKernelProbes(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	a, out := boxProbeApp(cfg, "windows", "amd64", &boxProbeRunner{}, false)
	if _, err := a.UseBackend("box"); err != nil {
		t.Fatal(err)
	}
	_ = a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON})
	var report boxDoctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Ready || len(report.Checks) != 3 || report.Checks[0].Status != openshell.StatusFail ||
		!strings.Contains(report.Checks[0].Detail, "Windows and WSL2") {
		t.Fatalf("Windows Box doctor = %+v", report)
	}
}

func TestBoxDoctorNamespaceAndAppArmorMissingCases(t *testing.T) {
	for _, tc := range []struct {
		name     string
		values   map[string]string
		userns   openshell.CheckStatus
		unpriv   openshell.CheckStatus
		wantWarn bool
	}{
		{"available", map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n"}, openshell.StatusPass, openshell.StatusPass, false},
		{"disabled", map[string]string{"/proc/sys/user/max_user_namespaces": "0\n", "/proc/sys/kernel/unprivileged_userns_clone": "0\n"}, openshell.StatusFail, openshell.StatusFail, false},
		{"missing", map[string]string{}, openshell.StatusFail, openshell.StatusFail, false},
		{"apparmor restriction", map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1\n"}, openshell.StatusPass, openshell.StatusPass, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(path string) ([]byte, error) {
				if v, ok := tc.values[path]; ok {
					return []byte(v), nil
				}
				return nil, errors.New("unavailable")
			}
			checks := boxNamespaceChecks(read)
			if checks[0].Status != tc.userns || checks[1].Status != tc.unpriv || (len(checks) == 3) != tc.wantWarn {
				t.Fatalf("namespace checks = %+v", checks)
			}
			if tc.wantWarn && !strings.Contains(checks[2].Detail, "root-owned copy") {
				t.Fatal("AppArmor recommendation omitted the bounded root-owned profile")
			}
		})
	}
}
