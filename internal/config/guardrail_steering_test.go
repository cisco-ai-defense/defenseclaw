// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const steeringLayersYAML = `config_version: 9
guardrail:
  rules:
    steering_enabled: true
    steering:
      - id: OPS-DELETE
        finding_pattern: CMD-RM-RF
        why: Deleted folders cannot be restored from this machine.
        instead: Move the folder to the project trash directory instead of deleting it.
  connectors:
    claudecode:
      rules: {steering_enabled: false}
  profiles:
    contractors:
      rules: {steering_enabled: false}
      connectors:
        codex:
          rules:
            steering_enabled: true
            steering: [{id: STEER-SUDO, instead: ""}]
`

// steering_enabled layers as guardrail.rules does, the narrowest scope that
// sets it deciding, and steering stays off when no scope does.
func TestSteeringEnabledLayersNarrowestFirstAndDefaultsOff(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	if DefaultConfig().SteeringEnabledForConnector("codex") {
		t.Fatal("steering is on in the default configuration")
	}
	cfg, err := LoadRuntimeV8FromBytes("config.yaml", []byte(steeringLayersYAML))
	if err != nil {
		t.Fatal(err)
	}
	for connector, want := range map[string]bool{"codex": true, "cursor": true, "claudecode": false, "": true} {
		if got := cfg.SteeringEnabledForConnector(connector); got != want {
			t.Errorf("base %q: steering on = %t, want %t", connector, got, want)
		}
	}
	derived, err := cfg.DerivedForProfile("contractors")
	if err != nil {
		t.Fatal(err)
	}
	for connector, want := range map[string]bool{"codex": true, "cursor": false, "claudecode": false} {
		if got := derived.SteeringEnabledForConnector(connector); got != want {
			t.Errorf("contractors %q: steering on = %t, want %t", connector, got, want)
		}
	}
	var entries []GuardrailSteeringEntry
	for _, layer := range derived.EffectiveRulesForConnector("codex") {
		entries = append(entries, layer.Steering...)
	}
	if len(entries) != 2 || entries[0].ID != "OPS-DELETE" || entries[0].FindingPattern != "CMD-RM-RF" ||
		entries[1].ID != "STEER-SUDO" || entries[1].Instead != "" {
		t.Fatalf("codex steering layers of contractors = %+v", entries)
	}
}

// Steering changes what the agent is told and never what a scan finds: a
// scope that sets only steering gives a scan outside the gateway no layer,
// and the digest form of rules without steering is unchanged.
func TestScanRulesLeaveSteeringOut(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	cfg, err := LoadRuntimeV8FromBytes("config.yaml", []byte(steeringLayersYAML))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.EffectiveRulesForConnector("codex")) != 1 {
		t.Fatalf("codex layers = %+v", cfg.EffectiveRulesForConnector("codex"))
	}
	if layers := cfg.ScanRulesForConnector("codex"); len(layers) != 0 {
		t.Fatalf("scan layers = %+v, want none", layers)
	}
	cfg.Guardrail.Rules.Disable = []string{"CMD-SUDO"}
	layers := cfg.ScanRulesForConnector("codex")
	if len(layers) != 1 || layers[0].SteeringEnabled != nil || layers[0].Steering != nil || layers[0].Disable[0] != "CMD-SUDO" {
		t.Fatalf("scan layers = %+v", layers)
	}
	encoded, err := json.Marshal(GuardrailRulesConfig{Disable: []string{"CMD-SUDO"}})
	if err != nil || strings.Contains(string(encoded), "Steering") {
		t.Fatalf("digest form of rules without steering = %s (%v)", encoded, err)
	}
}

// Every scope guardrail.rules takes accepts both steering keys, and the
// closed schema refuses a misspelled key or entry field at each.
func TestV8SchemaTakesSteeringAtEveryRulesScope(t *testing.T) {
	scopes := map[string]string{
		"guardrail":            "guardrail:\n  rules: %s\n",
		"connector":            "guardrail:\n  connectors:\n    codex:\n      rules: %s\n",
		"profile":              "guardrail:\n  profiles:\n    p:\n      rules: %s\n",
		"profile connector":    "guardrail:\n  profiles:\n    p:\n      connectors:\n        codex:\n          rules: %s\n",
		"automatic protection": "application_protection:\n  guardrail:\n    rules: %s\n",
	}
	const good = `{steering_enabled: true, steering: [{id: OPS-A, finding_pattern: "CMD-.+", instead: "Ask the user before running this step.", why: "It changes shared state.", preventive: true}]}`
	for name, scope := range scopes {
		doc := func(rules string) []byte {
			return []byte("config_version: 9\n" + strings.Replace(scope, "%s", rules, 1))
		}
		if err := ValidateV8SchemaBytes("admin.yaml", doc(good)); err != nil {
			t.Errorf("%s: steering refused: %v", name, err)
		}
		for _, bad := range []string{
			`{steering_enable: true}`,
			`{steering_enabled: "yes"}`,
			`{steering: [{id: OPS-A, text: "Ask the user before running this step."}]}`,
			`{steering: [{instead: "Ask the user before running this step."}]}`,
		} {
			var schemaErr *V8SchemaError
			if err := ValidateV8SchemaBytes("admin.yaml", doc(bad)); !errors.As(err, &schemaErr) {
				t.Errorf("%s: %s accepted (%v)", name, bad, err)
			}
		}
	}
}
