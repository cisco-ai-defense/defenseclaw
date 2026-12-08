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

package image

import (
	"errors"
	"fmt"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// ConfigureBuildSpec applies the inputs that come from managed or per-user
// sandbox image configuration. The manager, CLI builder, and action-mode
// evidence must select the same base, offline policy, and staged vendor
// binary, or the evidence can name an image the manager would not run.
func ConfigureBuildSpec(bs *BuildSpec, cfg *config.Config, dataDir string) error {
	if bs == nil || bs.Harness == nil || cfg == nil {
		return errors.New("sandbox image build needs a harness and configuration")
	}
	i := cfg.Sandbox.OpenShell.Image
	var staged []byte
	if bs.Harness.Name == "claudecode" {
		var err error
		staged, err = LoadStagedClaude(dataDir)
		if err != nil {
			return fmt.Errorf("staged Claude Code binary: %w", err)
		}
	}
	bs.HarnessVersion = i.HarnessVersions[bs.Harness.Name]
	bs.BaseImage = i.ResolveRef(i.Base, openshell.DefaultBaseImage)
	bs.ResolverToolBase = i.ResolveRef("", openshell.DefaultBaseImage)
	bs.Offline = i.EffectivePullPolicy() == "never"
	bs.StagedClaude = staged
	return nil
}
