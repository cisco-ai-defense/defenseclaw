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
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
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
	refuse := func(why, fix string) error {
		return &sandboxapi.BackendRefusal{
			Code: sandboxapi.ReasonBackendNotSetUp, What: "this command",
			Backend: sandboxbackend.Box, Why: why, Fix: fix,
		}
	}
	if options.DiscardRecovery {
		if a.ManagedHost() || onManagedHost() {
			return refuse("your organization has not enabled Strands Box on this computer", "Use `--backend openshell`; ask your administrator for access.")
		}
		if options.InstallOpenShell {
			return errors.New("choose either --discard-recovery or --install for Strands Box")
		}
		archive, err := boxsetup.DiscardRecovery(ctx, boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: a.dataDir()})
		if err != nil {
			if boxsetup.RetryableRecoveryError(err) {
				return boxRecoveryRefusal("this command", "another config writer or an interrupted request prevented Box recovery discard",
					"Retry the command after the config writer finishes.")
			}
			return boxRecoveryRefusal("this command", "the current config or Box recovery files need repair before discarding recovery",
				"Recovery detail: "+boxRecoveryDetail(err)+". Run `defenseclaw config validate`, inspect the Box recovery journal under the sandbox data directory, and retry `--discard-recovery`.")
		}
		if archive != "" {
			a.println("The interrupted Box setup journal was archived privately at", archive+".", "It may hold the only earlier config_version 9 source; the config.yaml.v9.bak backup may be older. Review the current config, then run `defenseclaw sandbox setup --backend box --install`.")
		} else {
			a.println("No interrupted Box setup journal was found. Run `defenseclaw sandbox setup --backend box --install` if Box is not ready.")
		}
		partials, scanErr := boxsetup.PartialRecoveryArchives(a.dataDir())
		if scanErr != nil {
			a.println("Incomplete Box journal copies could not be listed:", boxRecoveryDetail(scanErr))
		} else if partials.Count > 0 {
			a.println("Incomplete private Box journal copies remain from interrupted archive attempts:", partials.Count)
			for _, path := range partials.Paths {
				a.println("  ", path)
			}
			if hidden := partials.Count - len(partials.Paths); hidden > 0 {
				a.println("  and", hidden, "more in the sandbox data directory")
			}
			a.println("They may hold an earlier config. Review them and remove each exact file only when it is no longer needed.")
		}
		return nil
	}
	if _, err := a.recoverBoxSetup(ctx, "this setup"); err != nil {
		return err
	}
	dataDir := a.dataDir()
	setup := boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: dataDir}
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
		return refuse("Strands Box (preview) on macOS is not available in this build yet",
			"Use `--backend openshell`; this build does not support Strands Box on macOS arm64.")
	}
	if a.GOOS != "linux" || a.GOARCH != "amd64" && a.GOARCH != "arm64" {
		return refuse("Strands Box (preview) requires Linux on amd64 or arm64 in this build",
			"Use `--backend openshell`; this build does not support Strands Box on this host class.")
	}
	if !a.Cfg.Sandbox.Admin.AllowsRuntime(sandboxbackend.Box) {
		return refuse("the sandbox administrator does not allow the box runtime", "Use a runtime your administrator allows.")
	}
	if binary := a.Cfg.Sandbox.Box.Binary; binary != "" {
		if err := install.PinnedBinary(binary, a.GOOS, a.GOARCH, "box"); err != nil {
			if !repairableManagedBoxTarget(dataDir, binary) {
				return refuse("the configured Box binary is not a private managed install target",
					"Choose a pinned Box binary or remove sandbox.box.binary before reinstalling.")
			}
			if !boxInstallConsented(options) {
				var pin *install.PinFailure
				if errors.As(err, &pin) {
					return refuse("the installed box no longer matches its SHA-256 pin",
						"Run `defenseclaw sandbox setup --backend box --install` again.")
				}
				return refuse("the configured Box binary cannot be read and checked",
					"Run `defenseclaw sandbox setup --backend box --install` again.")
			}
		}
	}
	if !boxInstallConsented(options) {
		return refuse("the Box runtime is not set up on this computer", "Run `defenseclaw sandbox setup --backend box --install`, or use `--backend openshell`.")
	}
	setup.BinaryPath = a.Cfg.Sandbox.Box.Binary
	if setup.BinaryPath == "" {
		setup.BinaryPath = filepath.Join(dataDir, "sandbox", "box-bin", "box")
	}
	if err := boxsetup.Preflight(ctx, setup); err != nil {
		return refuse("the current config cannot be prepared for Strands Box (preview)",
			"Use a valid per-user config_version 9 or 10 config, then retry Box setup.")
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
	pinnedFiles := a.boxPinnedFiles
	if pinnedFiles == nil {
		pinnedFiles = install.PinnedFiles
	}
	setup.StagePins, err = pinnedFiles(a.GOOS, a.GOARCH)
	if err != nil {
		return refuse("this release has no pinned Box binary set for this platform", "Use `--backend openshell`.")
	}
	if err := boxsetup.Apply(ctx, setup); err != nil {
		return fmt.Errorf("install Strands Box (preview): %w", err)
	}
	a.Cfg.ConfigVersion = 10
	a.Cfg.Sandbox.Backend = string(sandboxbackend.Box)
	a.Cfg.Sandbox.Enabled = true
	a.Cfg.Sandbox.Box.Binary = setup.BinaryPath
	a.println("Strands Box (preview) installed from the pinned release.")
	if !slices.Contains(sandboxapi.SetUpBackends(a.Cfg), sandboxbackend.Box) {
		a.println(sandboxapi.UnregisteredBackendReason(sandboxbackend.Box, a.ManagedHost(), a.Cfg.Sandbox.Admin.RequestAccess))
	}
	return nil
}

func boxInstallConsented(options SetupOptions) bool {
	return options.InstallOpenShell || options.Yes
}

// A consented reinstall may replace DefenseClaw's own damaged or missing
// executable. It may not follow a linked path or repair an arbitrary custom
// binary. The transaction repeats these checks before publishing the stage.
func repairableManagedBoxTarget(dataDir, binary string) bool {
	root := filepath.Join(dataDir, "sandbox")
	binDir := filepath.Join(root, "box-bin")
	if binary != filepath.Join(binDir, "box") {
		return false
	}
	for _, path := range []string{dataDir, root} {
		if safefile.ValidatePrivateDirectory(path) != nil {
			return false
		}
	}
	if _, err := os.Lstat(binDir); errors.Is(err, os.ErrNotExist) {
		return true
	} else if err != nil || safefile.ValidatePrivateDirectory(binDir) != nil {
		return false
	}
	info, err := os.Lstat(binary)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	return err == nil && info.Mode().IsRegular() && safefile.ValidatePrivateFile(binary) == nil
}
