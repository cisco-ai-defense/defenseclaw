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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxSetupRefusesByNameBeforeOpenShellWork(t *testing.T) {
	for _, tc := range []struct {
		name, goos, goarch          string
		wsl, openshellOnly, managed bool
		why, fix                    string
	}{
		{"windows", "windows", "amd64", false, false, false, "Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`."},
		{"WSL2", "linux", "amd64", true, false, false, "Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`."},
		{"Intel Mac", "darwin", "amd64", false, false, false, "Strands Box requires macOS 15 or later on Apple silicon in this build", "Use `--backend openshell`."},
		{"macOS failed facts", "darwin", "arm64", false, false, false, "its IPv6 by-name address guard check did not pass on macOS arm64 in this build", "Use `--backend openshell`; this build does not support Strands Box on macOS arm64."},
		{"managed computer", "linux", "amd64", false, false, true, "your organization has not enabled Strands Box on this computer", "Use `--backend openshell`; ask your administrator for access."},
		{"unproven Linux architecture", "linux", "386", false, false, false, "its platform facts check did not pass on this host class in this build", "Use `--backend openshell`; this build does not support Strands Box on this host class."},
		{"runtime floor", "linux", "amd64", false, true, false, "the sandbox administrator does not allow the box runtime", "Use a runtime your administrator allows."},
		{"Linux runtime unavailable", "linux", "arm64", false, false, false, "the Box runtime is not set up on this computer", "Use `--backend openshell` until Box setup is available."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			if tc.openshellOnly {
				cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeOpenShell}
			}
			if tc.managed {
				cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
				cfg.Enterprise.Profile = managed.ProfileStandalone
			}
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: tc.goos, GOARCH: tc.goarch,
				WSL:        func() bool { return tc.wsl },
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true})
			var refusal *sandboxapi.BackendRefusal
			if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
				refusal.Backend != sandboxbackend.Box || refusal.What != "this command" ||
				refusal.Why != tc.why || refusal.Fix != tc.fix ||
				!strings.HasPrefix(refusal.Error(), "sandbox: this command is not available with Strands Box (preview): ") {
				t.Fatalf("Box setup refusal = %v, want Why=%q Fix=%q", err, tc.why, tc.fix)
			}
		})
	}
}

func TestBoxSetupRefusesUnpinnedCustomBinaryBeforeDownload(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "box")
	if err := os.WriteFile(binary, []byte("changed Box binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Sandbox.Box.Binary = binary
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
		HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
	}
	err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
		refusal.What != "this command" || refusal.Backend != sandboxbackend.Box ||
		refusal.Why != "the installed box no longer matches its SHA-256 pin" ||
		refusal.Fix != "Run `defenseclaw sandbox setup --backend box --install` again." {
		t.Fatalf("custom Box binary refusal = %v", err)
	}
}

func TestBoxSetupRefusesUnreadableCustomBinaryBeforeDownload(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(t.TempDir(), "missing-box")},
		{"directory", t.TempDir()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Sandbox.Box.Binary = tc.path
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true})
			var refusal *sandboxapi.BackendRefusal
			if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
				refusal.What != "this command" || refusal.Backend != sandboxbackend.Box ||
				refusal.Why != "the configured Box binary cannot be read and checked" ||
				refusal.Fix != "Choose a pinned Box binary or leave sandbox.box.binary out." {
				t.Fatalf("unreadable custom Box binary refusal = %v", err)
			}
		})
	}
}
