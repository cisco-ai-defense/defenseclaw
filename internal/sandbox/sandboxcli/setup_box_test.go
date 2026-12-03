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
		why                         string
	}{
		{"windows", "windows", "amd64", false, false, false, "unsupported on Windows and WSL2"},
		{"WSL2", "linux", "amd64", true, false, false, "unsupported on Windows and WSL2"},
		{"Intel Mac", "darwin", "amd64", false, false, false, "requires macOS 15 or later on Apple silicon"},
		{"macOS failed facts", "darwin", "arm64", false, false, false, "IPv6 by-name address guard check did not pass"},
		{"managed computer", "linux", "amd64", false, false, true, "organization has not enabled Strands Box"},
		{"unproven Linux architecture", "linux", "386", false, false, false, "platform facts check did not pass"},
		{"runtime floor", "linux", "amd64", false, true, false, "sandbox administrator does not allow the box runtime"},
		{"Linux runtime unavailable", "linux", "arm64", false, false, false, "Box runtime is not set up"},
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
				refusal.Backend != sandboxbackend.Box || !strings.Contains(refusal.Why, tc.why) {
				t.Fatalf("Box setup refusal = %v, want %q", err, tc.why)
			}
		})
	}
}
