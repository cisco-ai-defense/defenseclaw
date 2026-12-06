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

package compile

import (
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestEffectiveFieldCoverage(t *testing.T) {
	typ := reflect.TypeOf(packs.Effective{})
	if len(effectiveCoverage) != typ.NumField() {
		t.Errorf("coverage has %d rows for %d Effective fields", len(effectiveCoverage), typ.NumField())
	}
	for i := range typ.NumField() {
		field := typ.Field(i)
		switch effectiveCoverage[field.Name] {
		case compiled, hookEnforced, unenforceable:
		default:
			t.Errorf("Effective.%s has no enforcement disposition", field.Name)
		}
	}
	for name := range effectiveCoverage {
		if _, ok := typ.FieldByName(name); !ok {
			t.Errorf("coverage names removed Effective.%s", name)
		}
	}
}

func TestBoxRefusesUnenforceableDeniesAndLimits(t *testing.T) {
	base, _, err := packs.Resolve(config.DefaultConfig(), packs.Flags{})
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(base); err != nil {
		t.Fatalf("default pack with unused host-port permission was refused: %v", err)
	}
	for _, tc := range []struct {
		name, rule string
		set        func(*packs.Effective)
	}{
		{"process tree", "observe.process_tree", func(e *packs.Effective) { e.ProcessTree = true }},
		{"CPU", "resources.cpu", func(e *packs.Effective) { e.Resources.CPU = "1" }},
		{"memory", "resources.memory", func(e *packs.Effective) { e.Resources.Memory = "1GiB" }},
		{"large upload block", "egress.block_large_uploads", func(e *packs.Effective) { e.Egress.BlockLargeUploads = true }},
		{"host ports", "mcp.host_ports", func(e *packs.Effective) { e.MCP.HostPorts = []int{8080} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eff := *base
			tc.set(&eff)
			err := Check(&eff)
			api := sandboxapi.AsError(err)
			if api == nil || api.Code != sandboxapi.CodeRuleUnenforceable || api.HTTPStatus() != 400 || !strings.Contains(api.Message, tc.rule) {
				t.Fatalf("%s = %v, want named rule_unenforceable", tc.name, err)
			}
		})
	}
	if err := Check(nil); !sandboxapi.IsCode(err, sandboxapi.CodePackInvalid) {
		t.Fatalf("missing policy = %v", err)
	}
}

func TestBoxCompilerUsesAdminRuntimeFloor(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeOpenShell}
	eff, _, err := packs.Resolve(cfg, packs.Flags{})
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(eff); !sandboxapi.IsCode(err, sandboxapi.CodeBackendUnsupported) {
		t.Fatalf("openshell-only floor = %v, want Box refusal", err)
	}
}

func TestBoxUnenforceableRuleNamesItsResolvedSource(t *testing.T) {
	eff, violations, err := packs.Resolve(config.DefaultConfig(), packs.Flags{CPU: "1"})
	if err != nil || len(violations) != 0 {
		t.Fatalf("resolve CPU request = %v, %+v", err, violations)
	}
	setting, ok := eff.Setting("resources.cpu")
	if !ok || setting.Origin != "--cpu" {
		t.Fatalf("CPU source = %+v, %v", setting, ok)
	}
	api := sandboxapi.AsError(Check(eff))
	if api == nil || api.Code != sandboxapi.CodeRuleUnenforceable || api.HTTPStatus() != 400 ||
		!strings.Contains(api.Message, "resources.cpu from --cpu") ||
		strings.Contains(api.Message, "resources.cpu from the resolved policy") {
		t.Fatalf("Box refusal lost its source: %v", api)
	}
}

func TestBoxBuiltInPacksKeepBenignHarnessAdmission(t *testing.T) {
	for _, pack := range []string{"open", "balanced", "strict"} {
		for _, harness := range []string{"claudecode", "codex"} {
			t.Run(pack+"/"+harness, func(t *testing.T) {
				eff, violations, err := packs.Resolve(config.DefaultConfig(), packs.Flags{Pack: pack, Harness: harness})
				if err != nil || len(violations) != 0 {
					t.Fatalf("resolve = %v, %+v", err, violations)
				}
				if err := Check(eff); err != nil {
					t.Fatalf("benign %s/%s policy refused: %v", pack, harness, err)
				}
			})
		}
	}
}
