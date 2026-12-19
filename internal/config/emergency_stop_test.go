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
	"reflect"
	"strings"
	"testing"
)

func TestEmergencyStopConfigDefaults(t *testing.T) {
	zero := EmergencyStopConfig{}
	if !zero.IsEnabled() || zero.SignedInbox ||
		zero.EffectiveSandboxLayer() != EmergencyStopLayerAuto ||
		zero.EffectiveProcessLayer() != EmergencyStopLayerAuto ||
		zero.EffectiveKernelLayer() != EmergencyStopLayerAuto ||
		zero.EffectiveEgressLayer() != EmergencyStopLayerOff {
		t.Fatalf("unexpected zero-value defaults: %+v", zero)
	}
	if !zero.IsDefault() {
		t.Fatal("zero value must be semantic default")
	}
	def := DefaultConfig().EmergencyStop
	if !def.IsDefault() || !def.IsEnabled() {
		t.Fatalf("DefaultConfig().EmergencyStop = %+v, want defaults", def)
	}
}

func TestEmergencyStopConfigLoadAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", dir)
	path := filepath.Join(dir, DefaultConfigName)

	raw := `config_version: 9
emergency_stop:
  enabled: false
  signed_inbox: true
  layers:
    sandbox: off
    process: auto
    kernel: off
    egress: auto
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.EmergencyStop.IsEnabled() {
		t.Fatal("expected enabled=false")
	}
	if !cfg.EmergencyStop.SignedInbox {
		t.Fatal("expected signed_inbox=true")
	}
	if cfg.EmergencyStop.EffectiveSandboxLayer() != EmergencyStopLayerOff ||
		cfg.EmergencyStop.EffectiveProcessLayer() != EmergencyStopLayerAuto ||
		cfg.EmergencyStop.EffectiveKernelLayer() != EmergencyStopLayerOff ||
		cfg.EmergencyStop.EffectiveEgressLayer() != EmergencyStopLayerAuto {
		t.Fatalf("unexpected layers: %+v", cfg.EmergencyStop.Layers)
	}
}

func TestEmergencyStopConfigSchemaRejectsInvalidLayer(t *testing.T) {
	raw := "config_version: 9\nemergency_stop:\n  layers:\n    kernel: enforce\n"
	if err := ValidateV8SchemaBytes("config.yaml", []byte(raw)); err == nil {
		t.Fatal("expected schema validation failure for invalid emergency_stop.layers.kernel")
	}
}

func TestEmergencyStopConfigRefusedUnderSecureClient(t *testing.T) {
	cfg := &Config{
		DeploymentMode: "managed_enterprise",
		Enterprise:     EnterpriseConfig{Profile: "secure_client"},
		EmergencyStop:  DefaultEmergencyStopConfig(),
	}
	if err := cfg.ValidateEmergencyStop(); err != nil {
		t.Fatalf("default unset emergency_stop must pass under Secure Client: %v", err)
	}
	cfg.EmergencyStop.declared = true
	if err := cfg.ValidateEmergencyStop(); err == nil || !strings.Contains(err.Error(), "Secure Client") {
		t.Fatalf("explicit emergency_stop under Secure Client = %v, want Secure Client refusal", err)
	}
	cfg.EmergencyStop.declared = false
	cfg.EmergencyStop.SignedInbox = true
	if err := cfg.ValidateEmergencyStop(); err == nil || !strings.Contains(err.Error(), "Secure Client") {
		t.Fatalf("non-default emergency_stop under Secure Client = %v, want Secure Client refusal", err)
	}
}

func TestEmergencyStopDeclaredSurvivesDeepCopy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", dir)
	path := filepath.Join(dir, DefaultConfigName)
	raw := "config_version: 9\nemergency_stop:\n  signed_inbox: true\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if !cfg.EmergencyStop.declared {
		t.Fatal("expected declared=true after loading explicit emergency_stop block")
	}
	cp, err := cfg.DeepCopy()
	if err != nil {
		t.Fatalf("DeepCopy: %v", err)
	}
	if !cp.EmergencyStop.declared {
		t.Fatal("DeepCopy dropped EmergencyStop.declared")
	}
	if !reflect.DeepEqual(cfg.EmergencyStop, cp.EmergencyStop) {
		t.Fatalf("DeepCopy EmergencyStop differs: got %#v want %#v", cp.EmergencyStop, cfg.EmergencyStop)
	}
}
