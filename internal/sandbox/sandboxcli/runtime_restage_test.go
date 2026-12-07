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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

func runtimeStateForSettings(t *testing.T, settings openshell.DockerImageSettings) *openshell.GatewayConfigState {
	t.Helper()
	dir := t.TempDir()
	toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
		"default_image = \"" + settings.DefaultImage + "\"\nsupervisor_image = \"" + settings.SupervisorImage + "\"\n" +
		"sandbox_runtime_image = \"" + settings.SandboxRuntimeImage + "\"\nimage_pull_policy = \"" + settings.ImagePullPolicy + "\"\n" +
		"supervisor_bin = \"" + settings.SupervisorBin + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestPerUserMirrorUsesInstalledReleaseDespiteEnterprisePin(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/openshell"
	ta.Cfg.Enterprise.Sandbox.OpenShell.Version = "0.1.6"
	settings, configured := configuredDockerImageSettings(ta.Cfg, openshell.DockerImageSettings{}, openshell.DockerImageSettings{}, "0.1.9")
	if !configured || settings.SupervisorImage != "registry.example/openshell/nvidia/openshell/supervisor:0.1.9" || settings.SandboxRuntimeImage != "registry.example/openshell/nvidia/openshell/sandbox:0.1.9" {
		t.Fatalf("installed 0.1.9 mirror selection: %+v, configured=%t", settings, configured)
	}
}

func TestPerUserStageAndDoctorUseRunningReleaseDespiteEnterprisePin(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/openshell"
	ta.Cfg.Enterprise.Sandbox.OpenShell.Version = "0.1.6"
	_, supervisor, sandbox := configuredImageRefsForRelease(ta.Cfg, "0.1.9")
	if supervisor != "registry.example/openshell/nvidia/openshell/supervisor:0.1.9" ||
		sandbox != "registry.example/openshell/nvidia/openshell/sandbox:0.1.9" {
		t.Fatalf("stage and doctor chose supervisor=%q, sandbox=%q; want running release 0.1.9", supervisor, sandbox)
	}
}

func TestCrashRetryChangingOnlySandboxImageKeepsOriginalRollback(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "registry.example/openshell/supervisor:0.1.9"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), target, &ta.gateway.state); err != nil {
		t.Fatal(err)
	}
	first := *ta.gateway.planned[0].DockerImages
	installer.UpgradeFromVersion, err = openshell.ParseVersion("0.1.8")
	if err != nil {
		t.Fatal(err)
	}
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "registry.example/openshell/sandbox:new"
	undo, err := installer.StageRuntimeImages(context.Background(), target, runtimeStateForSettings(t, first))
	if err != nil || undo == nil {
		t.Fatalf("retry after crash: undo %t, err %v", undo != nil, err)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeFrom == nil || *receipt.ImageUpgradeFrom != (openshell.DockerImageSettings{}) {
		t.Fatalf("retry lost original rollback point: %+v, %v", receipt, err)
	}
}

func TestRuntimeStageKeepsCurrentSupervisorBin(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/openshell"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	current := openshell.DockerImageSettings{SupervisorBin: "/new/supervisor"}
	state := runtimeStateForSettings(t, current)
	receipt, err := ta.loadReceipt()
	if err != nil {
		t.Fatal(err)
	}
	receipt.ImageSettingsBefore = &openshell.DockerImageSettings{SupervisorBin: "/old/supervisor"}
	if err := ta.saveReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), target, state); err != nil {
		t.Fatal(err)
	}
	if len(ta.gateway.planned) != 1 || ta.gateway.planned[0].DockerImages.SupervisorBin != current.SupervisorBin {
		t.Fatalf("stage changed supervisor_bin: %+v", ta.gateway.planned)
	}
}

func TestUpgradePrecheckUsesCurrentSupervisorBin(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/openshell"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	state := runtimeStateForSettings(t, openshell.DockerImageSettings{})
	receipt, err := ta.loadReceipt()
	if err != nil {
		t.Fatal(err)
	}
	receipt.ImageSettingsBefore = &openshell.DockerImageSettings{SupervisorBin: "/old/supervisor"}
	if err := ta.saveReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	images, _ := installer.UpgradeRuntimeImages(target, state)
	if len(images) != 2 {
		t.Fatalf("pre-pull checked %d images, want supervisor and sandbox runtime: %v", len(images), images)
	}
}

func TestRetryForNewReleaseRefusesPreviousStagedRefs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "registry.example/supervisor:0.1.9"
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "registry.example/sandbox:0.1.9"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	firstTarget, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), firstTarget, &ta.gateway.state); err != nil {
		t.Fatal(err)
	}
	staged := *ta.gateway.planned[0].DockerImages
	installer.UpgradeFromVersion, err = openshell.ParseVersion("0.1.6")
	if err != nil {
		t.Fatal(err)
	}
	nextTarget, err := openshell.ParseVersion("0.1.10")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), nextTarget, runtimeStateForSettings(t, staged)); err == nil {
		t.Fatal("retry accepted the previous release's explicitly configured runtime refs")
	}
}

func TestEffectiveRuntimeImageResolutionMatrix(t *testing.T) {
	for _, mode := range []string{"default", "explicit", "mirrored"} {
		for _, pin := range []string{"0.1.6", "0.1.9", "0.1.10"} {
			for _, gateway := range []string{"0.1.6", "0.1.9"} {
				t.Run(mode+"/pin="+pin+"/gateway="+gateway, func(t *testing.T) {
					ta := newTestApp(t, "")
					ta.Cfg.Enterprise.Sandbox.OpenShell.Version = pin
					ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
					switch mode {
					case "explicit":
						ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "ghcr.io/nvidia/openshell/supervisor:" + pin
						ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "ghcr.io/nvidia/openshell/sandbox:" + pin
					case "mirrored":
						ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.example/mirror"
					}
					before := openshell.DockerImageSettings{}
					desired := openshell.DockerImageSettings{ImagePullPolicy: "never"}
					if mode != "default" {
						_, desired.SupervisorImage, desired.SandboxRuntimeImage = configuredImageRefsForRelease(ta.Cfg, gateway)
					}
					refused := refuseRuntimeRefsOnOlderGateway(ta.Cfg, before, desired, gateway) != nil
					wantRefused := mode != "default" && gateway == "0.1.6" &&
						(mode == "mirrored" || pin != "0.1.6")
					if refused != wantRefused {
						t.Fatalf("refused=%t, want %t; desired=%+v", refused, wantRefused, desired)
					}
				})
			}
		}
	}
}

func TestChangedRuntimeStageRetryRestoresOriginalGatewayRefs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.first/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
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
	retryState := runtimeStateForSettings(t, first)
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.second/openshell"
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

func TestCommittedRuntimeStageStartsNextUpgradeFromCurrentRefs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.first/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	firstTarget, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), firstTarget, &ta.gateway.state); err != nil {
		t.Fatal(err)
	}
	first := *ta.gateway.planned[0].DockerImages
	state := runtimeStateForSettings(t, first)
	ta.gateway.state = *state
	if err := installer.CommitRuntimeImages(context.Background(), firstTarget); err != nil {
		t.Fatal(err)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeTarget != "" || receipt.ImageUpgradeRefs != nil || receipt.ImageUpgradeFrom != nil {
		t.Fatalf("committed upgrade left rollback marker: %+v, %v", receipt, err)
	}
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.second/openshell"
	secondTarget, err := openshell.ParseVersion("0.1.10")
	if err != nil {
		t.Fatal(err)
	}
	undo, err := installer.StageRuntimeImages(context.Background(), secondTarget, state)
	if err != nil || undo == nil {
		t.Fatalf("next stage: undo %t, err %v", undo != nil, err)
	}
	receipt, err = ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeFrom == nil || *receipt.ImageUpgradeFrom != first {
		t.Fatalf("next upgrade restore point = %+v, want current refs %+v: %v", receipt, first, err)
	}
	if err := undo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(ta.gateway.planned); n != 3 || ta.gateway.planned[n-1].DockerImages == nil || *ta.gateway.planned[n-1].DockerImages != first {
		t.Fatalf("next upgrade restored older refs: %+v", ta.gateway.planned)
	}
}

func TestOldCompletedMarkerCannotBecomeNextUpgradeRestorePoint(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.first/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	firstTarget, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), firstTarget, &ta.gateway.state); err != nil {
		t.Fatal(err)
	}
	first := *ta.gateway.planned[0].DockerImages
	state := runtimeStateForSettings(t, first)
	// The CLI has committed the first release, but the receipt write was
	// interrupted. The next upgrade must treat its current refs as the old
	// state, even while the old marker is still on disk.
	installer.UpgradeFromVersion = firstTarget
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.second/openshell"
	secondTarget, err := openshell.ParseVersion("0.1.10")
	if err != nil {
		t.Fatal(err)
	}
	undo, err := installer.StageRuntimeImages(context.Background(), secondTarget, state)
	if err != nil || undo == nil {
		t.Fatalf("next stage: undo %t, err %v", undo != nil, err)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeFrom == nil || *receipt.ImageUpgradeFrom != first {
		t.Fatalf("next upgrade used the older release as restore point: %+v, %v", receipt, err)
	}
}
