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
)

func TestManagedVersionChangeRefusesUnchangedExplicitRuntimeIDs(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		name := "docker"
		if fallback {
			name = "docker fallback"
		}
		t.Run(name, func(t *testing.T) {
			h := newOSHost(t, "linux")
			oldSupervisor := "sha256:" + strings.Repeat("a", 64)
			oldRuntime := "sha256:" + strings.Repeat("b", 64)
			driver := config.EnterpriseOpenShellDriverDocker
			previous := &openshellApplied{Enabled: true, Driver: driver, Version: "0.1.6",
				SupervisorImage: oldSupervisor, SandboxRuntimeImage: oldRuntime}
			if fallback {
				driver = config.EnterpriseOpenShellDriverVM
				previous.Driver = driver
				previous.Fallback = config.EnterpriseOpenShellFallbackDocker
			}
			s := openshellSettings{
				Enabled: true, Install: config.EnterpriseOpenShellInstallSetup, Driver: driver,
				Version: "0.1.9", GatewayPort: 18972,
				Image: config.OpenShellImageConfig{Supervisor: oldSupervisor, SandboxRuntime: oldRuntime},
			}
			if fallback {
				s.Fallback = config.EnterpriseOpenShellFallbackDocker
			}
			check := func() error {
				next := s.rendered("")
				return h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: next}, previous)
			}
			if err := check(); err == nil ||
				!strings.Contains(err.Error(), "update sandbox.openshell.image.supervisor") {
				t.Fatalf("unchanged supervisor accepted: %v", err)
			}
			s.Image.Supervisor = "sha256:" + strings.Repeat("c", 64)
			if err := check(); err == nil ||
				!strings.Contains(err.Error(), "update sandbox.openshell.image.sandbox_runtime") {
				t.Fatalf("unchanged sandbox runtime accepted: %v", err)
			}
			s.Image.SandboxRuntime = "sha256:" + strings.Repeat("d", 64)
			if err := check(); err != nil {
				t.Fatalf("updated target release refs refused: %v", err)
			}
		})
	}
}

func TestManagedRuntimeRefsUseCommittedRecordDuringRetry(t *testing.T) {
	h := newOSHost(t, "linux")
	old := "sha256:" + strings.Repeat("a", 64)
	next := "sha256:" + strings.Repeat("b", 64)
	previous := &openshellApplied{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.6", SupervisorImage: old}
	s := openshellSettings{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.9",
		Image: config.OpenShellImageConfig{Supervisor: next}}
	if err := h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous); err != nil {
		t.Fatalf("retry with target refs refused: %v", err)
	}
}

func TestManagedImplicitRuntimePromotionRefusesOldRelease(t *testing.T) {
	h := newOSHost(t, "linux")
	previous := &openshellApplied{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker,
		Version: "0.1.6", SupervisorImage: "ghcr.io/nvidia/openshell/supervisor:0.1.6"}
	s := openshellSettings{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.9",
		Image: config.OpenShellImageConfig{
			Supervisor:     "ghcr.io/nvidia/openshell/supervisor:0.1.9",
			SandboxRuntime: "ghcr.io/nvidia/openshell/sandbox:0.1.6",
		}}
	if err := h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous); err == nil || !strings.Contains(err.Error(), "sandbox_runtime") {
		t.Fatalf("promoted prior default runtime accepted: %v", err)
	}
}

func TestManagedRuntimeRefsIgnorePartialTargetRenderForEmptyAppliedRefs(t *testing.T) {
	h := newOSHost(t, "linux")
	target := "sha256:" + strings.Repeat("b", 64)
	previous := &openshellApplied{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.6"}
	s := openshellSettings{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.9",
		Image: config.OpenShellImageConfig{Supervisor: target}}
	if err := h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous); err != nil {
		t.Fatalf("retry read a partial target render instead of empty committed refs: %v", err)
	}
}

func TestManagedAppliedRecordCapturesDockerRuntimeRefs(t *testing.T) {
	for _, driver := range []string{config.EnterpriseOpenShellDriverDocker, config.EnterpriseOpenShellDriverVM} {
		s := openshellSettings{Enabled: true, Driver: driver, Version: "0.1.9", GatewayPort: 18972,
			Image: config.OpenShellImageConfig{Supervisor: "sha256:" + strings.Repeat("a", 64), SandboxRuntime: "sha256:" + strings.Repeat("b", 64)}}
		if driver == config.EnterpriseOpenShellDriverVM {
			s.Fallback = config.EnterpriseOpenShellFallbackDocker
		}
		got := appliedOf(&openshellPlan{settings: s, rendered: s.rendered("")})
		if got.SupervisorImage != s.Image.Supervisor || got.SandboxRuntimeImage != s.Image.SandboxRuntime {
			t.Fatalf("%s committed refs = %s, %s", driver, got.SupervisorImage, got.SandboxRuntimeImage)
		}
	}
}

func TestManagedRuntimeRefsRequireExactVersionAndCompareNormalizedVersions(t *testing.T) {
	h := newOSHost(t, "linux")
	old := "sha256:" + strings.Repeat("a", 64)
	previous := &openshellApplied{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.6"}
	s := openshellSettings{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "", Image: config.OpenShellImageConfig{Supervisor: old}}
	check := func() error {
		return h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous)
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "exact enterprise.sandbox.openshell.version") {
		t.Fatalf("inexact version accepted with explicit runtime ref: %v", err)
	}
	s.Version = "v0.1.6"
	if err := check(); err != nil {
		t.Fatalf("same normalized version refused: %v", err)
	}
	s.Driver = config.EnterpriseOpenShellDriverVM
	s.Version = ""
	if err := check(); err != nil {
		t.Fatalf("VM-only settings should not need Docker image version: %v", err)
	}
}
