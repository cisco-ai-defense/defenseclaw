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
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxBoxConfigVersionShape(t *testing.T) {
	const box = "sandbox:\n  backend: box\n  box:\n    binary: /opt/box/bin/box\n    data_dir: /var/lib/box-state\n    decision_log:\n      allows: true\n"
	v10 := []byte("config_version: 10\n" + box)
	if err := ValidateV8SchemaBytes("config.yaml", v10); err != nil {
		t.Fatalf("v10 Box schema: %v", err)
	}
	cfg, err := loadConfigSource("config.yaml", v10, false, false)
	if err != nil {
		t.Fatalf("v10 Box load: %v", err)
	}
	if cfg.Sandbox.Backend != "box" || cfg.Sandbox.Box.Binary != "/opt/box/bin/box" ||
		cfg.Sandbox.Box.DataDir != "/var/lib/box-state" || !cfg.Sandbox.Box.DecisionLog.Allows {
		t.Fatalf("v10 Box config was not decoded: %+v", cfg.Sandbox.Box)
	}
	for _, raw := range [][]byte{
		[]byte("config_version: 9\n" + box),
		[]byte("config_version: 10\nsandbox:\n  backend: box\n  box:\n    unrecognized: true\n"),
	} {
		if err := ValidateV8SchemaBytes("config.yaml", raw); err == nil {
			t.Fatalf("unsupported Box source accepted: %s", raw)
		}
	}
	_, err = MigrateV10ToV9(context.Background(), MigrateV10Input{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), Source: v10, DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "sandbox.backend") {
		t.Fatalf("Box backend downgrade = %v, want named v10-only backend refusal", err)
	}
	_, err = MigrateV10ToV9(context.Background(), MigrateV10Input{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		Source:     []byte(strings.Replace(string(v10), "  backend: box\n", "", 1)), DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "sandbox.box") {
		t.Fatalf("Box key downgrade = %v, want named v10-only key refusal", err)
	}
}

func TestSandboxBoxConfigRejectsRelativePaths(t *testing.T) {
	for _, box := range []SandboxBoxConfig{
		{Binary: "box"}, {Binary: "/opt/../box"},
		{DataDir: "box-state"}, {DataDir: "/var/../box-state"},
	} {
		if err := (&SandboxConfig{Box: box}).Validate(); err == nil {
			t.Errorf("Box path %+v was accepted", box)
		}
	}
}
