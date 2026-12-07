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

//go:build linux || darwin

package gateway

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

func TestManagedImageRelayKeepsRegistryAndPullPolicy(t *testing.T) {
	const prefix = "registry.internal/openshell"
	t.Run("gateway settings", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Sandbox.OpenShell.Image.RegistryPrefix = prefix
		cfg.Sandbox.OpenShell.Image.PullPolicy = "never"
		cfg.Sandbox.OpenShell.Image.Supervisor = "sha256:" + strings.Repeat("a", 64)
		cfg.Sandbox.OpenShell.Image.SandboxRuntime = "sha256:" + strings.Repeat("b", 64)
		settings := sandboxOperational(cfg, config.SandboxAdminConfig{})
		data, err := json.Marshal(settings.Image)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"registry_prefix", "pull_policy", "supervisor", "sandbox_runtime"} {
			if !strings.Contains(string(data), `"`+field+`"`) {
				t.Errorf("managed image settings lost %s: %s", field, data)
			}
		}
	})
	t.Run("account daemon", func(t *testing.T) {
		f := newSandboxDaemonFixture(t, func(o *SandboxDaemonOptions) {
			if err := json.Unmarshal([]byte(`{"registry_prefix":"`+prefix+`","pull_policy":"never"}`), &o.Settings.Operational.Image); err != nil {
				t.Fatal(err)
			}
		})
		img := f.d.config().Sandbox.OpenShell.Image
		if img.RegistryPrefix != prefix || img.PullPolicy != "never" {
			t.Fatalf("managed daemon image settings = %+v", img)
		}
		if got := img.ResolveRef(img.Base, openshell.DefaultBaseImage); !strings.HasPrefix(got, prefix+"/") {
			t.Fatalf("managed image build still uses public base %q", got)
		}
	})
}
