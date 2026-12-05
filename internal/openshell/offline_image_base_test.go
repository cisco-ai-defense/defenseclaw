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

package openshell_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/openshell"
	"github.com/defenseclaw/defenseclaw/internal/openshell/openshelltest"
)

// This test compiles at the release base and fails there: a staged
// supervisor ref was skipped by upgrade's image preparation.
func TestUpgradeUsesConfiguredRuntimeImages(t *testing.T) {
	dir := t.TempDir()
	body := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
		"supervisor_image = \"registry.internal/supervisor:0.1.6\"\n" +
		"sandbox_runtime_image = \"registry.internal/sandbox:0.1.6\"\n" +
		"image_pull_policy = \"never\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux", Runner: &openshelltest.Runner{}}).Read()
	if err != nil {
		t.Fatal(err)
	}
	v, _ := openshell.ParseVersion("0.1.6")
	want := []string{"registry.internal/supervisor:0.1.6", "registry.internal/sandbox:0.1.6"}
	if got := st.RuntimeImages(v); !slices.Equal(got, want) {
		t.Fatalf("upgrade images = %v; want the staged refs %v", got, want)
	}
}

func TestRenderedDockerImageSettingsRoundTrip(t *testing.T) {
	r := openshell.RenderedGateway{
		BindAddress: "127.0.0.1:17670", ComputeDriver: openshell.DriverDocker,
		DefaultImage:    "registry.internal/base@sha256:" + strings.Repeat("a", 64),
		SupervisorImage: "registry.internal/supervisor:0.1.6", SandboxRuntimeImage: "registry.internal/sandbox:0.1.6",
		ImagePullPolicy: "never",
	}
	body, err := r.TOML()
	if err != nil {
		t.Fatal(err)
	}
	got, err := openshell.ParseRenderedGateway(body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.DefaultImage != r.DefaultImage || got.SupervisorImage != r.SupervisorImage ||
		got.SandboxRuntimeImage != r.SandboxRuntimeImage || got.ImagePullPolicy != "never" {
		t.Fatalf("rendered Docker images = %+v", got)
	}
}
