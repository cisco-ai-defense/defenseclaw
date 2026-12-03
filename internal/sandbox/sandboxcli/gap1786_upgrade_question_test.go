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

package sandboxcli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// rel-1-0-10:GAP-1786: a Mac on OpenShell 0.1.6 to 0.1.8 that setup
// upgrades in the same run was asked the MicroVM question with only the
// claim that MicroVMs do not start, though the upgrade setup offers next
// installs a release that starts them. Setup says so in the question.
func TestGAP1786MacMicroVMQuestionNamesTheUpgradeThatStartsThem(t *testing.T) {
	const questionStart = "Run sandboxes in OpenShell MicroVMs? "
	const afterUpgrade = "MicroVMs start once OpenShell " + openshell.InstallerVersion + " is installed"
	const unsupported = "MicroVMs do not start"
	for _, tc := range []struct {
		name, version, want, avoid string
		driver                     openshell.ComputeDriver
	}{
		{"docker_with_upgrade", "0.1.8", afterUpgrade, unsupported, openshell.DriverDocker},
		{"vm_with_upgrade", "0.1.8", afterUpgrade, unsupported, openshell.DriverVM},
		{"unmanaged_no_upgrade", "0.1.8", "MicroVMs need OpenShell " + openshell.MicroVMStartsOnMacMin + " or later", "until OpenShell fixes", openshell.DriverDocker},
		{"already_upgraded", openshell.MicroVMStartsOnMacMin, "Each sandbox gets its own kernel and disk", unsupported, openshell.DriverDocker},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta := setupApp(t, "\nn\n", "", false)
			ta.GOOS = "darwin"
			ta.gateway.state.Env = map[string]string{openshell.EnvTelemetryEnabled: "false"}
			ta.gateway.state.TOMLPath = filepath.Join(ta.home, ".config", "openshell", "gateway.toml")
			ta.HostDoctor = macReport(tc.driver, func(r *openshell.DoctorReport) {
				r.CLIVersion = tc.version
				if tc.version == "0.1.8" {
					r.Get(openshell.CheckIDCLI).Status = openshell.StatusWarn
				}
				if tc.name == "unmanaged_no_upgrade" {
					r.Service = &openshell.ServiceState{Manager: "brew", Unit: openshell.GatewayFormula}
				}
			})
			ta.gateway.applyRes = &openshell.GatewayApplyResult{}
			_, _ = useGateway(ta)
			_ = ta.Setup(bg, SetupOptions{SkipImages: true, NoWrappers: true})
			_, question, ok := strings.Cut(ta.output(), questionStart)
			if !ok {
				t.Fatalf("MicroVM question missing from setup output:\n%s", ta.output())
			}
			question, _, _ = strings.Cut(question, "\n")
			has(t, question, tc.want)
			lacks(t, question, tc.avoid)
		})
	}
}
