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
	"fmt"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// setupBox applies every side-effect-free refusal before downloading. A
// verified stage is then committed with config_version 10 and the Box keys
// under one config lock with an on-disk rollback journal.
func (a *App) setupBox(ctx context.Context, options SetupOptions) error {
	if a.Cfg == nil {
		return errors.New("DefenseClaw is not set up yet; run `defenseclaw init` first")
	}
	dataDir := a.dataDir()
	setup := boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: dataDir}
	recovered, err := boxsetup.Recover(ctx, setup)
	if err != nil {
		return &sandboxapi.BackendRefusal{Code: sandboxapi.ReasonBackendNotSetUp,
			Backend: sandboxbackend.Box, What: "this setup",
			Why: "an interrupted Box setup cannot be recovered safely: " + err.Error(),
			Fix: "Keep the recovery journal and current files. Resolve the reported state, then retry setup."}
	}
	if recovered {
		a.Cfg, err = config.LoadFromFile(a.ConfigPath)
		if err != nil {
			return fmt.Errorf("reload the restored config after Box setup recovery: %w", err)
		}
		dataDir = a.dataDir()
		setup.DataDir = dataDir
	}
	refuse := func(why, fix string) error {
		return &sandboxapi.BackendRefusal{
			Code: sandboxapi.ReasonBackendNotSetUp, What: "this command",
			Backend: sandboxbackend.Box, Why: why, Fix: fix,
		}
	}
	if a.ManagedHost() || onManagedHost() {
		return refuse("your organization has not enabled Strands Box on this computer", "Use `--backend openshell`; ask your administrator for access.")
	}
	if a.GOOS == "windows" || a.GOOS == "linux" && a.WSL() {
		return refuse("Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`.")
	}
	if a.GOOS == "darwin" {
		if a.GOARCH != "arm64" {
			return refuse("Strands Box requires macOS 15 or later on Apple silicon in this build", "Use `--backend openshell`.")
		}
		return refuse("its IPv6 by-name address guard check did not pass on macOS arm64 in this build",
			"Use `--backend openshell`; this build does not support Strands Box on macOS arm64.")
	}
	if a.GOOS != "linux" || a.GOARCH != "amd64" && a.GOARCH != "arm64" {
		return refuse("its platform facts check did not pass on this host class in this build",
			"Use `--backend openshell`; this build does not support Strands Box on this host class.")
	}
	if !a.Cfg.Sandbox.Admin.AllowsRuntime(sandboxbackend.Box) {
		return refuse("the sandbox administrator does not allow the box runtime", "Use a runtime your administrator allows.")
	}
	if binary := a.Cfg.Sandbox.Box.Binary; binary != "" {
		if err := install.PinnedBinary(binary, a.GOOS, a.GOARCH, "box"); err != nil {
			var pin *install.PinFailure
			if errors.As(err, &pin) {
				return refuse("the installed box no longer matches its SHA-256 pin",
					"Run `defenseclaw sandbox setup --backend box --install` again.")
			}
			return refuse("the configured Box binary cannot be read and checked",
				"Choose a pinned Box binary or leave sandbox.box.binary out.")
		}
	}
	if !options.InstallOpenShell && !options.Yes {
		return refuse("the Box runtime is not set up on this computer", "Use `--backend openshell` until Box setup is available.")
	}
	stageRelease := a.boxStage
	if stageRelease == nil {
		stageRelease = func(ctx context.Context, dataDir, goos, goarch string) (string, error) {
			return install.Stage(ctx, dataDir, goos, goarch, a.BoxDownloadTransport)
		}
	}
	stage, err := stageRelease(ctx, dataDir, a.GOOS, a.GOARCH)
	if err != nil {
		var pin *install.PinFailure
		if errors.As(err, &pin) {
			why := "its SHA-256 pin check failed for `" + pin.Artifact + "`"
			if pin.Archive {
				why = "its SHA-256 pin check failed for the Linux tarball"
			}
			return &sandboxapi.BackendRefusal{Code: sandboxapi.ReasonBackendNotSetUp,
				Backend: sandboxbackend.Box, What: "this download", Why: why,
				Fix: "Nothing was installed; use `--backend openshell`."}
		}
		return fmt.Errorf("download the pinned Strands Box release: %w", err)
	}
	defer os.RemoveAll(stage)
	setup.StageDir = stage
	setup.BinaryPath = a.Cfg.Sandbox.Box.Binary
	if setup.BinaryPath == "" {
		setup.BinaryPath = filepath.Join(dataDir, "sandbox", "box-bin", "box")
	}
	if err := boxsetup.Apply(ctx, setup); err != nil {
		return fmt.Errorf("install Strands Box (preview): %w", err)
	}
	a.Cfg.ConfigVersion = 10
	a.Cfg.Sandbox.Backend = string(sandboxbackend.Box)
	a.Cfg.Sandbox.Enabled = true
	a.Cfg.Sandbox.Box.Binary = setup.BinaryPath
	a.println("Strands Box (preview) installed from the pinned release.")
	return nil
}
