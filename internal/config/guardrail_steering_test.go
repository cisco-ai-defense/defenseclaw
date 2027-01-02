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
	"maps"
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

// An explicit steering_enabled: false digests like the unset key while no
// scope the digest covers sets it true: both leave steering off. A true, and
// a false that turns a wider true off, change the digest.
func TestSteeringOffDigestsLikeTheUnsetKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	digests := func(doc string) map[string]string {
		t.Helper()
		cfg, err := LoadRuntimeV8FromBytes("config.yaml", []byte("config_version: 9\n"+doc))
		if err != nil {
			t.Fatalf("%v\n%s", err, doc)
		}
		before, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		if out["guardrail"], err = GuardrailPolicyDigest(cfg); err != nil {
			t.Fatal(err)
		}
		profiles, err := cfg.DeriveGuardrailProfiles()
		if err != nil {
			t.Fatal(err)
		}
		for name, profile := range profiles {
			out[name] = profile.Digest
		}
		if after, _ := json.Marshal(cfg); string(after) != string(before) {
			t.Fatalf("digesting changed the configuration\n%s", doc)
		}
		return out
	}
	for name, scope := range map[string]string{
		"guardrail":                      "guardrail:\n  mode: action\n%s",
		"connector":                      "guardrail:\n  connectors:\n    codex:\n      mode: action\n    %s",
		"profile":                        "guardrail:\n  profiles:\n    p:\n      mode: action\n    %s",
		"profile connector":              "guardrail:\n  profiles:\n    p:\n      connectors:\n        codex:\n          mode: action\n        %s",
		"automatic protection":           "application_protection:\n  guardrail:\n    mode: action\n  %s",
		"automatic protection connector": "application_protection:\n  connectors:\n    codex:\n      guardrail:\n        mode: action\n      %s",
	} {
		rules := func(value string) string {
			if value != "" {
				value = "  rules: " + value + "\n"
			}
			return strings.Replace(scope, "%s", value, 1)
		}
		unset := digests(rules(""))
		if got := digests(rules("{steering_enabled: false}")); !maps.Equal(got, unset) {
			t.Errorf("%s: false digests %v, unset %v", name, got, unset)
		}
		if got := digests(rules("{steering_enabled: true}")); maps.Equal(got, unset) {
			t.Errorf("%s: true digests like unset", name)
		}
		if got, want := digests(rules("{disable: [CMD-SUDO], steering_enabled: false}")), digests(rules("{disable: [CMD-SUDO]}")); !maps.Equal(got, want) {
			t.Errorf("%s: false beside another rule digests %v, unset %v", name, got, want)
		}
	}

	const wider = "guardrail:\n  rules: {steering_enabled: true}\n"
	const connector = "  connectors: {codex: {mode: action%s}}\n"
	const profile = "  profiles: {p: {mode: action%s}, q: {rules: {steering_enabled: %s}}}\n"
	const off = ", rules: {steering_enabled: false}"
	if maps.Equal(digests(wider+strings.Replace(connector, "%s", off, 1)), digests(wider+strings.Replace(connector, "%s", "", 1))) {
		t.Error("a connector false under a true digests like no false")
	}
	with := func(p, q string) string { return strings.Replace(strings.Replace(profile, "%s", p, 1), "%s", q, 1) }
	if digests(wider + with(off, "true"))["p"] == digests(wider + with("", "true"))["p"] {
		t.Error("a profile false under a true digests like no false")
	}
	if got, want := digests("guardrail:\n" + with(off, "true"))["p"], digests("guardrail:\n" + with("", "true"))["p"]; got != want {
		t.Errorf("a true in another profile changed what a false digests as: %s, unset %s", got, want)
	}
}
