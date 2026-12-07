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
	"os"
	"path/filepath"
	"runtime"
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
	cfg.Sandbox.Enabled = true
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
	for _, id := range []string{"box-platform", "box-binary", "box-pin", "box-userns", "box-runs"} {
		found := false
		for _, c := range report.Checks {
			found = found || c.ID == id
			if c.ID == "box-runs" && (c.Status != openshell.StatusSkip || !strings.Contains(c.Detail, sandboxapi.BoxRunsUnsupported)) {
				t.Errorf("Box doctor did not name the Preview run limit: %+v", c)
			}
		}
		if !found {
			t.Errorf("missing Box doctor check %s", id)
		}
	}
}

func TestBoxDoctorNamesPrivateLaunchPrerequisitesWhenPinStatusFails(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("installed Box launch is Linux-only in this build")
	}
	for _, tc := range []struct {
		name  string
		drift func(string, string) error
	}{
		{"public data directory", func(dataDir, _ string) error { return os.Chmod(dataDir, 0o755) }},
		{"non-executable binary", func(_, binary string) error { return os.Chmod(binary, 0o600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DataDir = t.TempDir()
			privateBoxProbeData(t, cfg)
			binDir := filepath.Join(cfg.DataDir, "sandbox", "box-bin")
			if err := os.MkdirAll(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
				if err := os.WriteFile(filepath.Join(binDir, name), []byte("fixture"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
			a.boxPinVerifier = func(string, string, string, string) error { return nil }
			if _, err := a.UseBackend("box"); err != nil {
				t.Fatal(err)
			}
			_ = a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON})
			var before boxDoctorReport
			if err := json.Unmarshal(out.Bytes(), &before); err != nil {
				t.Fatal(err)
			}
			pinHealthy := false
			for _, check := range before.Checks {
				pinHealthy = pinHealthy || check.ID == "box-pin" && check.Status == openshell.StatusPass
			}
			if !pinHealthy {
				t.Fatalf("the fixture was not launch-ready before %s drift: %+v", tc.name, before.Checks)
			}
			out.Reset()
			if err := tc.drift(cfg.DataDir, filepath.Join(binDir, "box")); err != nil {
				t.Fatal(err)
			}
			_ = a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON})
			var report boxDoctorReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			for _, check := range report.Checks {
				if check.ID != "box-pin" {
					continue
				}
				if check.Status != openshell.StatusFail || !strings.Contains(check.Detail, "private directory permissions and executable files") ||
					strings.Contains(check.Detail, "does not match this release's SHA-256 pin") {
					t.Fatalf("doctor gave inaccurate pin advice for %s: %+v", tc.name, check)
				}
				return
			}
			t.Fatal("doctor omitted the Box install integrity check")
		})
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
		name          string
		values        map[string]string
		userns        openshell.CheckStatus
		unpriv        openshell.CheckStatus
		profileStatus openshell.CheckStatus
		profileDetail string
	}{
		{name: "available", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass},
		{name: "no separate unprivileged control", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass},
		{name: "disabled", values: map[string]string{"/proc/sys/user/max_user_namespaces": "0\n", "/proc/sys/kernel/unprivileged_userns_clone": "0\n"}, userns: openshell.StatusFail, unpriv: openshell.StatusFail},
		{name: "missing", values: map[string]string{}, userns: openshell.StatusFail, unpriv: openshell.StatusFail},
		{name: "AppArmor restriction off", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "0\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass},
		{name: "apparmor restriction", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass, profileStatus: openshell.StatusFail, profileDetail: "separate trusted launcher"},
		{name: "malformed AppArmor state", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "unknown\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass, profileStatus: openshell.StatusFail, profileDetail: "cannot be read safely"},
		{name: "out-of-range AppArmor state", values: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n", "/proc/sys/kernel/unprivileged_userns_clone": "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "2\n"}, userns: openshell.StatusPass, unpriv: openshell.StatusPass, profileStatus: openshell.StatusFail, profileDetail: "cannot be read safely"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(path string) ([]byte, error) {
				if v, ok := tc.values[path]; ok {
					return []byte(v), nil
				}
				return nil, os.ErrNotExist
			}
			checks := boxNamespaceChecks(read)
			if checks[0].Status != tc.userns || checks[1].Status != tc.unpriv ||
				(len(checks) == 3) != (tc.profileStatus != "") {
				t.Fatalf("namespace checks = %+v", checks)
			}
			if tc.profileStatus != "" && (checks[2].Status != tc.profileStatus ||
				!strings.Contains(checks[2].Detail, tc.profileDetail)) {
				t.Fatalf("AppArmor state check = %+v", checks[2])
			}
		})
	}
	t.Run("unreadable AppArmor state", func(t *testing.T) {
		read := func(path string) ([]byte, error) {
			if path == "/proc/sys/kernel/apparmor_restrict_unprivileged_userns" {
				return nil, errors.New("read denied")
			}
			return []byte("1\n"), nil
		}
		checks := boxNamespaceChecks(read)
		if len(checks) != 3 || checks[2].Status != openshell.StatusFail ||
			!strings.Contains(checks[2].Detail, "cannot be read safely") {
			t.Fatalf("unreadable restriction was not a failed doctor check: %+v", checks)
		}
	})
}
