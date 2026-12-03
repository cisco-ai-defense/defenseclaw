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
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestSandboxBackendsReportsBoxPinWithoutRunningTheBinary(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	runner := &probeRunner{version: "openshell 0.1.9\n"}
	a, _ := backendsApp(cfg, "linux", "amd64", runner, true)
	boxRow := func() sandboxapi.BackendRow {
		t.Helper()
		for _, row := range a.BackendsReport(context.Background()).Backends {
			if row.Name == sandboxbackend.Box {
				return row
			}
		}
		t.Fatal("Box row missing")
		return sandboxapi.BackendRow{}
	}
	if row := boxRow(); row.Installed || row.PinVerified != nil || row.Supported != install.Version {
		t.Fatalf("absent Box = %+v", row)
	}
	path := filepath.Join(cfg.DataDir, "sandbox", "box-bin", "box")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("untrusted fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	if row := boxRow(); !row.Installed || row.PinVerified == nil || *row.PinVerified ||
		row.Version != "" || row.VersionSupported {
		t.Fatalf("unverified Box = %+v", row)
	}
	if len(runner.cmds) != 2 {
		t.Fatalf("Box probe executed a command: %+v", runner.cmds)
	}
}
