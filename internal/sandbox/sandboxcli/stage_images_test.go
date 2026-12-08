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
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

type stageDockerFake struct{ calls []string }

func stageImagesForTest(ctx context.Context, cfg *config.Config, dataDir string, docker *stageDockerFake, dir string) error {
	base, supervisor, sandbox := configuredImageRefsForRelease(cfg, "")
	return stageImagesWithRefs(ctx, dataDir, docker, dir, base, supervisor, sandbox, true)
}

func (f *stageDockerFake) Getenv(string) string { return "" }
func (f *stageDockerFake) Run(_ context.Context, _ io.Reader, _, _ io.Writer, args ...string) error {
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[0] == "image" {
		return nil
	}
	if args[0] == "load" {
		return nil
	}
	return errors.New("unexpected Docker call")
}

func TestStageImagesImportsAllThreeWithoutNetwork(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"base.tar", "supervisor.tar", "sandbox.tar"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	cfg.Sandbox.OpenShell.Image.Base = "sha256:" + strings.Repeat("a", 64)
	cfg.Sandbox.OpenShell.Image.Supervisor = "registry.internal/supervisor:0.1.6"
	cfg.Sandbox.OpenShell.Image.SandboxRuntime = "registry.internal/sandbox:0.1.6"
	f := &stageDockerFake{}
	if err := stageImagesForTest(context.Background(), cfg, t.TempDir(), f, root); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 6 || strings.Contains(strings.Join(f.calls, " "), " pull ") || f.calls[2] != "load" {
		t.Fatalf("Docker calls = %v", f.calls)
	}
	arch := "x86_64"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64"
	}
	if err := os.WriteFile(filepath.Join(root, "claude-"+arch), []byte("wrong vendor binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stageImagesForTest(context.Background(), cfg, t.TempDir(), f, root); err == nil || !strings.Contains(err.Error(), "pinned release") {
		t.Fatalf("unverified vendor binary accepted: %v", err)
	}
	if err := os.Remove(filepath.Join(root, "claude-"+arch)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "sandbox.tar")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "base.tar"), filepath.Join(root, "sandbox.tar")); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := stageImagesForTest(context.Background(), cfg, t.TempDir(), f, root); err == nil || len(f.calls) != 0 {
		t.Fatalf("symlink archive accepted or Docker mutated first: %v, %v", err, f.calls)
	}
}

func TestDoctorShowsEachOfflineImage(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	ta.Cfg.Sandbox.OpenShell.Image.Base = "sha256:" + strings.Repeat("a", 64)
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("b", 64)
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("c", 64)
	ta.ImageInspect = func(_ context.Context, ref string) error {
		if ref == ta.Cfg.Sandbox.OpenShell.Image.Supervisor {
			return errors.New("missing")
		}
		return nil
	}
	rows := ta.runtimeImageChecks(context.Background(), "")
	if len(rows) != 3 || rows[0].ID != CheckIDBaseImage || rows[1].ID != CheckIDSupervisorImage ||
		rows[1].Status != openshell.StatusFail || rows[2].ID != CheckIDSandboxRuntimeImage {
		t.Fatalf("offline image rows = %+v", rows)
	}
}

func TestManagedDockerImageGatewayUsesFallback(t *testing.T) {
	paths := &openshell.RenderedPaths{TOML: "/etc/defenseclaw/openshell/gateway.toml", Env: "/etc/defenseclaw/openshell/gateway.env"}
	var visited []string
	read := func(path, env string) (openshell.RenderedGateway, string, error) {
		visited = append(visited, path)
		if env != paths.Env {
			t.Fatalf("environment path = %q", env)
		}
		if path == paths.TOML {
			return openshell.RenderedGateway{ComputeDriver: openshell.DriverVM}, "", nil
		}
		if path != "/etc/defenseclaw/openshell/"+openshell.GatewayFallbackTOMLFile {
			t.Fatalf("unexpected fallback path %q", path)
		}
		return openshell.RenderedGateway{ComputeDriver: openshell.DriverDocker, SupervisorImage: "registry.internal/supervisor:0.1.6"}, "", nil
	}
	r, err := managedDockerImageGatewayFrom(paths, read)
	if err != nil || r.SupervisorImage != "registry.internal/supervisor:0.1.6" || len(visited) != 2 {
		t.Fatalf("managed fallback images = %+v, %v; read %v", r, err, visited)
	}
}

func TestOfflineRuntimeDefaultsFollowGatewayRelease(t *testing.T) {
	_, supervisor, sandbox := configuredImageRefsForRelease(nil, "0.1.6")
	if supervisor != "ghcr.io/nvidia/openshell/supervisor:0.1.6" || sandbox != "ghcr.io/nvidia/openshell/sandbox:0.1.6" {
		t.Fatalf("runtime defaults for gateway 0.1.6 = %s, %s", supervisor, sandbox)
	}
}

func TestStageImagesUsesConfiguredTargetRefsBeforeCurrentGatewayRefs(t *testing.T) {
	for _, tc := range []struct {
		name, gatewayPolicy string
		registryPrefix      bool
	}{
		{name: "explicit refs", gatewayPolicy: "never"},
		{name: "configured policy", gatewayPolicy: "always"},
		{name: "registry prefix", gatewayPolicy: "never", registryPrefix: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(t, "")
			if tc.registryPrefix {
				ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.internal/openshell"
				ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
			} else {
				ta.Cfg.Sandbox.OpenShell.Image.Base = "sha256:" + strings.Repeat("a", 64)
				ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("b", 64)
				ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("c", 64)
				ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
			}
			dir := t.TempDir()
			toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
				"default_image = \"old/base:0.1.6\"\nsupervisor_image = \"old/supervisor:0.1.6\"\n" +
				"sandbox_runtime_image = \"old/sandbox:0.1.6\"\nimage_pull_policy = \"" + tc.gatewayPolicy + "\"\n"
			if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
				t.Fatal(err)
			}
			state, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
			if err != nil {
				t.Fatal(err)
			}
			ta.gateway.state = *state
			err = ta.StageImages(context.Background(), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), "base.tar") {
				t.Fatalf("staging used the old gateway refs or policy: %v", err)
			}
		})
	}
}

func TestOfflineRuntimePrereleaseTagsMatchGateway(t *testing.T) {
	_, supervisor, sandbox := configuredImageRefsForRelease(nil, "0.1.9-pre.1")
	if supervisor != "ghcr.io/nvidia/openshell/supervisor:0.1.9-pre.1" || sandbox != "ghcr.io/nvidia/openshell/sandbox:0.1.9-pre.1" {
		t.Fatalf("prerelease runtime defaults = %s, %s", supervisor, sandbox)
	}
}

func TestUpgradeChecksTargetReleaseOnInternalRegistry(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.internal/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "if_not_present"
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	images, policy := installer.UpgradeRuntimeImages(target, &openshell.GatewayConfigState{})
	if policy != "if_not_present" || len(images) != 2 || images[0] != "registry.internal/openshell/nvidia/openshell/supervisor:0.1.9" ||
		images[1] != "registry.internal/openshell/nvidia/openshell/sandbox:0.1.9" {
		t.Fatalf("target release images = %v, policy %q", images, policy)
	}
}

func TestUpgradeSkipsDockerRuntimeImagesForMicroVMWithRegistryPrefix(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.internal/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	images, policy := installer.UpgradeRuntimeImages(target, &openshell.GatewayConfigState{ComputeDriver: openshell.DriverVM})
	if len(images) != 0 || policy != "never" {
		t.Fatalf("MicroVM upgrade images = %v, policy %q", images, policy)
	}
}

func TestUpgradeStagesTheRuntimeRefsItCheckedBeforeRestart(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.internal/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	images, policy := installer.UpgradeRuntimeImages(target, &ta.gateway.state)
	if len(images) != 2 || policy != "never" {
		t.Fatalf("images checked before upgrade = %v, policy %q", images, policy)
	}
	undo, err := installer.StageRuntimeImages(context.Background(), target, &ta.gateway.state)
	if err != nil || undo == nil || len(ta.gateway.planned) != 1 || len(ta.gateway.written) != 1 || ta.gateway.restarts != 0 {
		t.Fatalf("stage = undo %t, err %v, plans %d, writes %d, restarts %d", undo != nil, err, len(ta.gateway.planned), len(ta.gateway.written), ta.gateway.restarts)
	}
	staged := ta.gateway.planned[0].DockerImages
	if staged == nil || staged.SupervisorImage != images[0] || staged.SandboxRuntimeImage != images[1] || staged.ImagePullPolicy != policy || !strings.HasPrefix(staged.DefaultImage, "registry.internal/openshell/") {
		t.Fatalf("staged refs = %+v, checked %v, policy %q", staged, images, policy)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageSettingsBefore == nil {
		t.Fatalf("image restore receipt = %+v, %v", receipt, err)
	}
	if err := undo(context.Background()); err != nil || len(ta.gateway.planned) != 2 || ta.gateway.planned[1].DockerImages == nil || *ta.gateway.planned[1].DockerImages != (openshell.DockerImageSettings{}) {
		t.Fatalf("undo staged refs = plans %v, err %v", ta.gateway.planned, err)
	}
}

type partialStageGateway struct {
	*fakeGateway
	writes int
}

func (g *partialStageGateway) Write(ctx context.Context, plan *openshell.GatewayPlan) (*openshell.GatewayApplyResult, error) {
	g.writes++
	res, err := g.fakeGateway.Write(ctx, plan)
	if g.writes == 1 {
		return res, errors.New("write failed after file replacement")
	}
	return res, err
}

func TestFailedRuntimeStageReturnsUndoForPartiallyWrittenConfig(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.RegistryPrefix = "registry.internal/openshell"
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	gw := &partialStageGateway{fakeGateway: ta.gateway}
	ta.Gateway = gw
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	undo, err := installer.StageRuntimeImages(context.Background(), target, &ta.gateway.state)
	if err == nil || undo == nil {
		t.Fatalf("partial write = undo %t, err %v", undo != nil, err)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeTarget != target.String() || receipt.ImageUpgradeRefs == nil || receipt.ImageUpgradeFrom == nil {
		t.Fatalf("partial write lacks retry marker: %+v, %v", receipt, err)
	}
	if err := undo(context.Background()); err != nil || gw.writes != 2 {
		t.Fatalf("undo partial write: %v, writes %d", err, gw.writes)
	}
	receipt, err = ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeTarget != "" || receipt.ImageUpgradeRefs != nil || receipt.ImageUpgradeFrom != nil {
		t.Fatalf("undo left retry marker: %+v, %v", receipt, err)
	}
}

func TestUpgradeRetryRecognizesItsPreviouslyStagedRuntimeRefs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("a", 64)
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("b", 64)
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	ta.gateway.state.ComputeDriver = openshell.DriverDocker
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	undo, err := installer.StageRuntimeImages(context.Background(), target, &ta.gateway.state)
	if err != nil || undo == nil {
		t.Fatalf("first stage: undo %t, err %v", undo != nil, err)
	}
	staged := ta.gateway.planned[0].DockerImages
	dir := t.TempDir()
	toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
		"supervisor_image = \"" + staged.SupervisorImage + "\"\nsandbox_runtime_image = \"" + staged.SandboxRuntimeImage + "\"\nimage_pull_policy = \"never\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	retryState, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
	if err != nil {
		t.Fatal(err)
	}
	retryUndo, err := installer.StageRuntimeImages(context.Background(), target, retryState)
	if err != nil || retryUndo == nil {
		t.Fatalf("retry of staged target refs = undo %t, err %v", retryUndo != nil, err)
	}
	if err := retryUndo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(ta.gateway.planned); n != 2 || ta.gateway.planned[n-1].DockerImages == nil || *ta.gateway.planned[n-1].DockerImages != (openshell.DockerImageSettings{}) {
		t.Fatalf("retry undo did not restore the original refs: %+v", ta.gateway.planned)
	}
	receipt, err := ta.loadReceipt()
	if err != nil || receipt.ImageUpgradeTarget != "" || receipt.ImageUpgradeRefs != nil || receipt.ImageUpgradeFrom != nil {
		t.Fatalf("undo left staged marker: %+v, %v", receipt, err)
	}
}

func TestSetupKeepsOldGatewayRefsWhenUpgradeIsDeclined(t *testing.T) {
	ta := setupApp(t, "", "", true)
	useGateway(ta)
	ta.HostDoctor = hostReport(func(r *openshell.DoctorReport) {
		r.CLIVersion, r.GatewayVersion = "0.1.6", "0.1.6"
		c := r.Get(openshell.CheckIDCLI)
		c.Status, c.Detail = openshell.StatusWarn, "0.1.6 at /usr/bin/openshell; a newer release is available"
		c.Fix = &openshell.Fix{Summary: "upgrade OpenShell", Command: "defenseclaw sandbox setup --install-openshell"}
	})
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("a", 64)
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("b", 64)
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	err := ta.Setup(context.Background(), SetupOptions{NonInteractive: true, SkipImages: true, NoWrappers: true})
	if err == nil || !strings.Contains(err.Error(), "setup --install-openshell") {
		t.Fatalf("old gateway accepted target release refs: %v\n%s", err, ta.output())
	}
	if len(ta.gateway.planned) != 0 || len(ta.gateway.written) != 0 || ta.gateway.applied != 0 {
		t.Fatalf("old gateway was changed before upgrade: plans %d, writes %d, applies %d", len(ta.gateway.planned), len(ta.gateway.written), ta.gateway.applied)
	}
}

func TestSetupRefusesInterruptedRuntimeStageOnOldCLI(t *testing.T) {
	ta := setupApp(t, "", "", true)
	useGateway(ta)
	ta.HostDoctor = hostReport(func(r *openshell.DoctorReport) {
		r.CLIVersion, r.GatewayVersion = "0.1.6", "0.1.6"
		c := r.Get(openshell.CheckIDCLI)
		c.Status, c.Detail = openshell.StatusWarn, "0.1.6 at /usr/bin/openshell; a newer release is available"
		c.Fix = &openshell.Fix{Summary: "upgrade OpenShell", Command: "defenseclaw sandbox setup --install-openshell"}
	})
	configured := openshell.DockerImageSettings{
		SupervisorImage:     "sha256:" + strings.Repeat("a", 64),
		SandboxRuntimeImage: "sha256:" + strings.Repeat("b", 64),
		ImagePullPolicy:     "never",
	}
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = configured.SupervisorImage
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = configured.SandboxRuntimeImage
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = configured.ImagePullPolicy
	dir := t.TempDir()
	toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\n" +
		"supervisor_image = \"" + configured.SupervisorImage + "\"\nsandbox_runtime_image = \"" + configured.SandboxRuntimeImage + "\"\nimage_pull_policy = \"never\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
	if err != nil {
		t.Fatal(err)
	}
	ta.gateway.state = *state
	previous := openshell.DockerImageSettings{}
	if err := ta.saveReceipt(&setupReceipt{ImageUpgradeTarget: openshell.InstallerVersion, ImageUpgradeRefs: &configured, ImageUpgradeFrom: &previous}); err != nil {
		t.Fatal(err)
	}
	err = ta.Setup(context.Background(), SetupOptions{NonInteractive: true, SkipImages: true, NoWrappers: true})
	if err == nil || !strings.Contains(err.Error(), "setup --install-openshell") {
		t.Fatalf("interrupted stage accepted on old CLI: %v\n%s", err, ta.output())
	}
	if len(ta.gateway.planned) != 0 || len(ta.gateway.written) != 0 || ta.gateway.applied != 0 {
		t.Fatalf("old gateway was changed: plans %d, writes %d, applies %d", len(ta.gateway.planned), len(ta.gateway.written), ta.gateway.applied)
	}
}

func TestUpgradeUsesConfiguredRuntimeImageIDs(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("a", 64)
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("b", 64)
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	images, policy := installer.UpgradeRuntimeImages(target, &openshell.GatewayConfigState{})
	if policy != "never" || len(images) != 2 || images[0] != ta.Cfg.Sandbox.OpenShell.Image.Supervisor || images[1] != ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime {
		t.Fatalf("configured target release images = %v, policy %q", images, policy)
	}
}

func TestUpgradeRefusesOldExplicitRuntimeIDs(t *testing.T) {
	ta := newTestApp(t, "")
	supervisor := "sha256:" + strings.Repeat("a", 64)
	sandbox := "sha256:" + strings.Repeat("b", 64)
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = supervisor
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = sandbox
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	dir := t.TempDir()
	toml := "[openshell.gateway]\ncompute_driver = \"docker\"\n[openshell.drivers.docker]\nsupervisor_image = \"" +
		supervisor + "\"\nsandbox_runtime_image = \"" + sandbox + "\"\nimage_pull_policy = \"never\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := (&openshell.GatewayConfigurator{Dir: dir, GOOS: "linux"}).Read()
	if err != nil {
		t.Fatal(err)
	}
	installer := ta.defaultInstaller(nil).(*openshell.Installer)
	target, err := openshell.ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.StageRuntimeImages(context.Background(), target, state); err == nil ||
		!strings.Contains(err.Error(), "update") {
		t.Fatalf("unchanged explicit runtime IDs accepted: %v", err)
	}
	if len(ta.gateway.written) != 0 {
		t.Fatal("stale runtime refs were written")
	}
}

func TestGatewayImageReceiptPreservesOriginalSettingsForReset(t *testing.T) {
	ta := newTestApp(t, "")
	original := openshell.DockerImageSettings{SupervisorImage: "operator/supervisor:1"}
	if err := ta.recordDockerImageSettings(original, true); err != nil {
		t.Fatal(err)
	}
	if err := ta.recordDockerImageSettings(openshell.DockerImageSettings{SupervisorImage: "mirror/supervisor:2"}, true); err != nil {
		t.Fatal(err)
	}
	r, err := ta.loadReceipt()
	if err != nil || r.ImageSettingsBefore == nil || *r.ImageSettingsBefore != original {
		t.Fatalf("original gateway refs not kept: %+v, %v", r, err)
	}
	if err := ta.recordDockerImageSettings(original, false); err != nil {
		t.Fatal(err)
	}
	r, err = ta.loadReceipt()
	if err != nil || r.ImageSettingsBefore != nil {
		t.Fatalf("image settings reset marker kept: %+v, %v", r, err)
	}
}

func TestStageImagesWithSupervisorBinaryNeedsOnlyTwoArchives(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"base.tar", "supervisor.tar"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &stageDockerFake{}
	if err := stageImagesWithRefs(context.Background(), t.TempDir(), f, dir, "sha256:"+strings.Repeat("a", 64), "supervisor:1", "sandbox:1", false); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 4 {
		t.Fatalf("Docker calls = %v", f.calls)
	}
}

func TestOfflineStageRefusesMutableRuntimeTagBeforeDocker(t *testing.T) {
	ta := newTestApp(t, "")
	ta.Cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
	ta.Cfg.Sandbox.OpenShell.Image.Base = "sha256:" + strings.Repeat("a", 64)
	ta.Cfg.Sandbox.OpenShell.Image.Supervisor = "registry.internal/supervisor:0.1.6"
	ta.Cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("c", 64)
	if err := ta.StageImages(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "immutable local sha256 image ID") {
		t.Fatalf("mutable supervisor tag accepted offline: %v", err)
	}
}

func TestStageImagesAcceptsLoadedDigestBaseArchiveAndRetagsAlias(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"base.tar", "supervisor.tar", "sandbox.tar"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	baseDigest := "sha256:" + strings.Repeat("a", 64)
	loadedID := "sha256:" + strings.Repeat("9", 64)
	alias := "defenseclaw/sandbox-base:" + strings.Repeat("a", 64)
	baseRef := "ghcr.io/nvidia/openshell-community/sandboxes/base@" + baseDigest
	supRef := "ghcr.io/nvidia/openshell/supervisor:0.1.9"
	sbxRef := "ghcr.io/nvidia/openshell/sandbox:0.1.9"
	localRefs := map[string]bool{supRef: true, sbxRef: true}
	loadCount := 0
	docker := &stageDockerFunc{fn: func(_ context.Context, _ io.Reader, stdout, _ io.Writer, args ...string) error {
		switch args[0] {
		case "load":
			loadCount++
			if loadCount == 1 {
				localRefs[loadedID] = true
				_, _ = io.WriteString(stdout, "Loaded image ID: "+loadedID+"\n")
			}
			return nil
		case "image":
			if len(args) == 3 && args[1] == "inspect" && localRefs[args[2]] {
				return nil
			}
			return errors.New("no such image")
		case "tag":
			if len(args) == 3 && localRefs[args[1]] {
				localRefs[args[2]] = true
				return nil
			}
			return errors.New("cannot tag")
		default:
			return errors.New("unexpected docker call")
		}
	}}
	if err := stageImagesWithRefs(context.Background(), t.TempDir(), docker, root, baseRef, supRef, sbxRef, true); err != nil {
		t.Fatalf("stageImagesWithRefs failed for digest-pinned base archive: %v", err)
	}
	if !localRefs[alias] {
		t.Fatalf("expected loaded base image to be tagged %s, localRefs=%v", alias, localRefs)
	}
	if err := inspectStagedImage(context.Background(), docker, baseRef); err != nil {
		t.Fatalf("inspectStagedImage failed after re-tag: %v", err)
	}
}

func TestStageImagesRejectsUnrelatedRepoTagForDigestBase(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"base.tar", "supervisor.tar", "sandbox.tar"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	baseDigest := "sha256:" + strings.Repeat("a", 64)
	baseRef := "ghcr.io/nvidia/openshell-community/sandboxes/base@" + baseDigest
	supRef := "ghcr.io/nvidia/openshell/supervisor:0.1.9"
	sbxRef := "ghcr.io/nvidia/openshell/sandbox:0.1.9"
	localRefs := map[string]bool{supRef: true, sbxRef: true, "evil/other:latest": true}
	loadCount := 0
	docker := &stageDockerFunc{fn: func(_ context.Context, _ io.Reader, stdout, _ io.Writer, args ...string) error {
		switch args[0] {
		case "load":
			loadCount++
			if loadCount == 1 {
				_, _ = io.WriteString(stdout, "Loaded image: evil/other:latest\n")
			}
			return nil
		case "image":
			if len(args) == 3 && args[1] == "inspect" && localRefs[args[2]] {
				return nil
			}
			return errors.New("no such image")
		default:
			return errors.New("unexpected docker call")
		}
	}}
	if err := stageImagesWithRefs(context.Background(), t.TempDir(), docker, root, baseRef, supRef, sbxRef, true); err == nil {
		t.Fatal("stageImagesWithRefs accepted unrelated repo tag for digest-pinned base")
	}
}

type stageDockerFunc struct {
	fn func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) error
}

func (f *stageDockerFunc) Getenv(string) string { return "" }
func (f *stageDockerFunc) Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	return f.fn(ctx, stdin, stdout, stderr, args...)
}
