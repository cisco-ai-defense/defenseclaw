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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// setupBox applies all refusals before any download or config write. The
// install transaction is added after the config v10 writer is integrated;
// until then a Box request must never enter the OpenShell setup flow.
func (a *App) setupBox(_ context.Context, _ SetupOptions) error {
	if a.Cfg == nil {
		return errors.New("DefenseClaw is not set up yet; run `defenseclaw init` first")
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
	return refuse("the Box runtime is not set up on this computer", "Use `--backend openshell` until Box setup is available.")
}
