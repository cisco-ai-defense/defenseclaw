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

//go:build !windows

package sandboxcli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/openshell"
)

func TestChangedRuntimeStageRetryRestoresOriginalGatewayRefs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.OpenShell.Image.RegistryPrefix = "registry.first/openshell"
	ta.Cfg.OpenShell.Image.PullPolicy = "if_not_present"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	firstUndo, err := installer.StageRuntimeImages(context.Background(), target, &ta.gateway.state)
	if err != nil || firstUndo == nil || len(ta.gateway.planned) != 1 {
		t.Fatalf("first stage: undo %t, plans %d, err %v", firstUndo != nil, len(ta.gateway.planned), err)
	}
	first := *ta.gateway.planned[0].DockerImages
	dir := t.TempDir()
	toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
		"default_image = \"" + first.DefaultImage + "\"\nsupervisor_image = \"" + first.SupervisorImage + "\"\n" +
		"sandbox_runtime_image = \"" + first.SandboxRuntimeImage + "\"\nimage_pull_policy = \"if_not_present\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	retryState, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
	if err != nil {
		t.Fatal(err)
	}
	ta.Cfg.OpenShell.Image.RegistryPrefix = "registry.second/openshell"
	retryUndo, err := installer.StageRuntimeImages(context.Background(), target, retryState)
	if err != nil || retryUndo == nil || len(ta.gateway.planned) != 2 {
		t.Fatalf("changed retry: undo %t, plans %d, err %v", retryUndo != nil, len(ta.gateway.planned), err)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeFrom == nil || *receipt.ImageUpgradeFrom != (openshell.DockerImageSettings{}) {
		t.Fatalf("changed retry lost original restore point: %+v, %v", receipt, err)
	}
	if err := retryUndo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(ta.gateway.planned); n != 3 || ta.gateway.planned[n-1].DockerImages == nil || *ta.gateway.planned[n-1].DockerImages != (openshell.DockerImageSettings{}) {
		t.Fatalf("changed retry restored the first target rather than original refs: %+v", ta.gateway.planned)
	}
}
