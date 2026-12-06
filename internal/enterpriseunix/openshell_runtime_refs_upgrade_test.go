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
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/openshell"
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
			before := openshell.RenderedGateway{
				BindAddress: "127.0.0.1:18972", ComputeDriver: openshell.DriverDocker, SupervisorImage: oldSupervisor,
				SandboxRuntimeImage: oldRuntime,
			}
			path := h.env.renderedTOMLPath()
			driver := config.EnterpriseOpenShellDriverDocker
			previous := &openshellApplied{Enabled: true, Driver: driver, Version: "0.1.6"}
			if fallback {
				path = h.env.renderedFallbackTOMLPath()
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
			read := func(toml, env string) (openshell.RenderedGateway, string, error) {
				if toml != h.env.P(path) || env != h.env.P(h.env.renderedEnvPath()) {
					t.Fatalf("read old render at %q, %q; want %q", toml, env, h.env.P(path))
				}
				return before, "", nil
			}
			check := func() error {
				next := s.rendered("")
				return h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: next}, previous, read)
			}
			if err := check(); err == nil ||
				!strings.Contains(err.Error(), "update openshell.image.supervisor") {
				t.Fatalf("unchanged supervisor accepted: %v", err)
			}
			s.Image.Supervisor = "sha256:" + strings.Repeat("c", 64)
			if err := check(); err == nil ||
				!strings.Contains(err.Error(), "update openshell.image.sandbox_runtime") {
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
	previous := &openshellApplied{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.6"}
	field := reflect.ValueOf(previous).Elem().FieldByName("SupervisorImage")
	if !field.IsValid() {
		t.Fatal("committed record does not store supervisor image")
	}
	field.SetString(old)
	s := openshellSettings{Enabled: true, Driver: config.EnterpriseOpenShellDriverDocker, Version: "0.1.9",
		Image: config.OpenShellImageConfig{Supervisor: next}}
	// The on-disk file was written during a failed first apply. The committed
	// record remains the source of truth for the retry.
	read := func(string, string) (openshell.RenderedGateway, string, error) {
		return openshell.RenderedGateway{SupervisorImage: next}, "", nil
	}
	if err := h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous, read); err != nil {
		t.Fatalf("retry with target refs refused: %v", err)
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
		return h.env.checkRuntimeRefsForVersionChange(&openshellPlan{settings: s, rendered: s.rendered("")}, previous,
			func(string, string) (openshell.RenderedGateway, string, error) {
				return openshell.RenderedGateway{}, "", nil
			})
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "exact enterprise.openshell.version") {
		t.Fatalf("inexact version accepted with explicit runtime ref: %v", err)
	}
	s.Version = "v0.1.6"
	if err := check(); err != nil {
		t.Fatalf("same normalized version refused: %v", err)
	}
}
