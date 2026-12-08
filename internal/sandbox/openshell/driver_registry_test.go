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

package openshell_test

import (
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// The registered defenseclaw.sandbox.driver values are the compute drivers
// DefenseClaw runs OpenShell sandboxes on plus the Agent Substrate sandbox
// classes, and nothing else: a value no producer can emit is not
// registered (podman and k8s gateways are refused, driver.go).
func TestRegisteredSandboxDriversAreTheOnesDefenseClawRuns(t *testing.T) {
	substrate := []string{audit.SandboxDriverGVisor, audit.SandboxDriverMicroVM}
	for _, v := range audit.SandboxDrivers {
		if slices.Contains(substrate, v) {
			continue
		}
		if d, ok := openshell.LookupDriver(v); !ok || string(d.Name) != v {
			t.Errorf("defenseclaw.sandbox.driver registers %q, which is no OpenShell compute driver DefenseClaw runs", v)
		}
	}
	for _, d := range []openshell.ComputeDriver{openshell.DriverDocker, openshell.DriverVM} {
		if !slices.Contains(audit.SandboxDrivers, string(d)) {
			t.Errorf("OpenShell compute driver %q is not a registered defenseclaw.sandbox.driver value", d)
		}
	}
}
