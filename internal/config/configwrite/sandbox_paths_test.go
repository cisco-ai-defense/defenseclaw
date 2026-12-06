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

package configwrite

import (
	"strings"
	"testing"
)

// Writers name config_version 10 sandbox paths; a config_version 9 file
// gets them at their openshell: spelling, and a config_version 10 file
// refuses the old spelling with the new name.
func TestPatchDocumentSpellsSandboxPathsForTheFileVersion(t *testing.T) {
	v9 := []byte("config_version: 9\nopenshell:\n  enabled: false\n")
	out, changed, err := patchDocument(v9, []Change{
		{Path: "sandbox.enabled", Value: true},
		{Path: "sandbox.egress.block", Value: []string{"paste.example"}},
		{Path: "sandbox.openshell.binary", Value: "/opt/openshell"},
		{Path: "enterprise.sandbox.openshell.driver", Value: "vm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{"openshell:\n  enabled: true\n", "  egress:\n    block:\n      - paste.example\n", "  binary: /opt/openshell\n", "enterprise:\n  openshell:\n    driver: vm\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("v9 patch lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "sandbox") {
		t.Errorf("a config_version 9 file got a sandbox key:\n%s", got)
	}
	if strings.Join(changed, ",") != "openshell.enabled,openshell.egress.block,openshell.binary,enterprise.openshell.driver" {
		t.Errorf("changed = %v, want the paths as the file spells them", changed)
	}
	if _, _, err := patchDocument(v9, []Change{{Path: "sandbox.backend", Value: "openshell"}}); err == nil || !strings.Contains(err.Error(), "run `defenseclaw config migrate` first") {
		t.Errorf("sandbox.backend on a config_version 9 file: err = %v, want the migrate hint", err)
	}
	if _, _, err := patchDocument(v9, []Change{{Path: "sandbox.box.binary", Value: "/opt/box/bin/box"}}); err == nil || !strings.Contains(err.Error(), "run `defenseclaw config migrate` first") {
		t.Errorf("sandbox.box.binary on a config_version 9 file: err = %v, want the migrate hint", err)
	}

	v10 := []byte("config_version: 10\nsandbox:\n  enabled: false\n")
	out, _, err = patchDocument(v10, []Change{{Path: "sandbox.enabled", Value: true}, {Path: "sandbox.openshell.egress_port", Value: 19002}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); !strings.Contains(got, "sandbox:\n  enabled: true\n  openshell:\n    egress_port: 19002\n") {
		t.Errorf("v10 patch:\n%s", got)
	}
	out, _, err = patchDocument(v10, []Change{
		{Path: "sandbox.backend", Value: "box"},
		{Path: "sandbox.box.binary", Value: "/opt/box/bin/box"},
		{Path: "sandbox.box.decision_log.allows", Value: true},
	})
	if err != nil || !strings.Contains(string(out), "  backend: box\n  box:\n    binary: /opt/box/bin/box\n    decision_log:\n      allows: true\n") {
		t.Errorf("v10 Box patch = %v:\n%s", err, out)
	}
	boxChanges := []string{"sandbox.box.binary", "sandbox.box.data_dir"}
	if got := RestartRequired(boxChanges); strings.Join(got, ",") != strings.Join(boxChanges, ",") {
		t.Errorf("Box restart paths = %v, want %v", got, boxChanges)
	}
	if got := RestartSettingPatterns(boxChanges); strings.Join(got, ",") != "sandbox.box" {
		t.Errorf("Box restart class = %v, want sandbox.box", got)
	}
	for _, old := range []string{"openshell.pack", "openshell", "enterprise.openshell.driver"} {
		if _, _, err := patchDocument(v10, []Change{{Path: old, Value: "x"}}); err == nil || !strings.Contains(err.Error(), "config_version 10") {
			t.Errorf("%s on a config_version 10 file: err = %v, want it refused with the new name", old, err)
		}
	}
}
