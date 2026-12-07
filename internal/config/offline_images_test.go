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

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineImageSettingsResolve(t *testing.T) {
	i := OpenShellImageConfig{RegistryPrefix: "registry.internal/mirror", PullPolicy: "if_not_present"}
	base := "ghcr.io/nvidia/openshell-community/sandboxes/base@sha256:" + strings.Repeat("a", 64)
	if got := i.ResolveRef("", base); got != "registry.internal/mirror/nvidia/openshell-community/sandboxes/base@sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("base mirror = %q", got)
	}
	if got := i.ResolveRef("custom.local/supervisor:1", "ghcr.io/nvidia/openshell/supervisor:1"); got != "custom.local/supervisor:1" {
		t.Fatalf("explicit ref = %q", got)
	}
	if err := validateOpenShellImage(i); err != nil {
		t.Fatal(err)
	}
	if err := validateOpenShellImage(OpenShellImageConfig{Base: "sha256:" + strings.Repeat("b", 64)}); err != nil {
		t.Fatalf("locally pinned image ID refused: %v", err)
	}
	// Existing configurations may name an unusable base while sandboxes are
	// disabled. The image builder validates it when the base is used.
	if err := validateOpenShellImage(OpenShellImageConfig{Base: "corp-base:1"}); err != nil {
		t.Fatalf("unused legacy base blocked config loading: %v", err)
	}
	allIDs := OpenShellImageConfig{Base: "sha256:" + strings.Repeat("a", 64), Supervisor: "sha256:" + strings.Repeat("b", 64),
		SandboxRuntime: "sha256:" + strings.Repeat("c", 64), PullPolicy: "never"}
	if err := validateOpenShellImage(allIDs); err != nil {
		t.Fatalf("offline image IDs refused: %v", err)
	}
	for _, bad := range []OpenShellImageConfig{
		{RegistryPrefix: "https://internal/repo"},
		{RegistryPrefix: "user:pass@internal/repo"},
		{RegistryPrefix: "namespace/only"},
		{PullPolicy: "Sometimes"},
		{PullPolicy: "always"}, // would pull a locally built overlay from a registry
		{PullPolicy: "never", Base: allIDs.Base, Supervisor: "registry/supervisor:1", SandboxRuntime: allIDs.SandboxRuntime},
		{Supervisor: "--help"},
	} {
		if err := validateOpenShellImage(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestManagedOfflineImageConfigVersion9(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := "config_version: 9\nopenshell:\n  image:\n    base: sha256:" + strings.Repeat("a", 64) + "\n    supervisor: sha256:" + strings.Repeat("b", 64) + "\n    sandbox_runtime: sha256:" + strings.Repeat("c", 64) + "\n    pull_policy: never\n    registry_prefix: registry.internal/mirror\nobservability: {}\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConfigVersion != 9 || cfg.Sandbox.OpenShell.Image.PullPolicy != "never" || cfg.Sandbox.OpenShell.Image.RegistryPrefix != "registry.internal/mirror" {
		t.Fatalf("offline image config = version %d, %+v", cfg.ConfigVersion, cfg.Sandbox.OpenShell.Image)
	}
}
