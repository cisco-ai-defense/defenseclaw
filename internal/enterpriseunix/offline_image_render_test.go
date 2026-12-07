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

package enterpriseunix

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

func TestManagedDockerRegistryPrefixRendersAllImages(t *testing.T) {
	s := openshellSettings{
		Version: "0.1.6", Driver: config.EnterpriseOpenShellDriverDocker,
		Image: config.OpenShellImageConfig{RegistryPrefix: "registry.internal/openshell", PullPolicy: "if_not_present"},
	}
	r := s.rendered("")
	if !strings.HasPrefix(r.DefaultImage, "registry.internal/openshell/nvidia/openshell-community/sandboxes/base@sha256:") ||
		r.SupervisorImage != "registry.internal/openshell/nvidia/openshell/supervisor:0.1.6" ||
		r.SandboxRuntimeImage != "registry.internal/openshell/nvidia/openshell/sandbox:0.1.6" ||
		r.ImagePullPolicy != "if_not_present" || r.ComputeDriver != openshell.DriverDocker {
		t.Fatalf("managed mirror images = %+v", r)
	}
}

func TestManagedDockerImageTagCanonicalVersion(t *testing.T) {
	s := openshellSettings{
		Version: "v0.1.9-pre.1", Driver: config.EnterpriseOpenShellDriverDocker,
		Image: config.OpenShellImageConfig{RegistryPrefix: "registry.internal/openshell"},
	}
	r := s.rendered("")
	if !strings.HasSuffix(r.SupervisorImage, ":0.1.9-pre.1") || !strings.HasSuffix(r.SandboxRuntimeImage, ":0.1.9-pre.1") {
		t.Fatalf("runtime image tags = %s, %s", r.SupervisorImage, r.SandboxRuntimeImage)
	}
}
