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
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestValidateHermesConnector(t *testing.T) {
	many := map[string]HermesProfileConfig{}
	for i := 0; i <= HermesMaxProfiles; i++ {
		many[fmt.Sprintf("p%d", i)] = HermesProfileConfig{}
	}
	cases := []struct {
		name     string
		profiles map[string]HermesProfileConfig
		want     string
	}{
		{"absent", nil, ""},
		{"two profiles", map[string]HermesProfileConfig{"alpha": {}, "beta": {Mode: "observe"}}, ""},
		{"action", map[string]HermesProfileConfig{"coder_2": {Mode: "Action"}}, ""},
		{"default is reserved", map[string]HermesProfileConfig{"default": {}}, "not a Hermes profile id"},
		{"upper case", map[string]HermesProfileConfig{"Alpha": {}}, "not a Hermes profile id"},
		{"leading dash", map[string]HermesProfileConfig{"-x": {}}, "not a Hermes profile id"},
		{"trailing newline", map[string]HermesProfileConfig{"alpha\n": {}}, "not a Hermes profile id"},
		{"path separator", map[string]HermesProfileConfig{"../alpha": {}}, "not a Hermes profile id"},
		{"too long", map[string]HermesProfileConfig{strings.Repeat("a", 65): {}}, "not a Hermes profile id"},
		{"bad mode", map[string]HermesProfileConfig{"alpha": {Mode: "enforce"}}, "must be observe or action"},
		{"too many", many, "at most 64"},
	}
	managedCfg := &Config{DeploymentMode: "managed_enterprise"}
	managedCfg.Connectors.Hermes.Profiles = map[string]HermesProfileConfig{"alpha": {}}
	if err := managedCfg.ValidateHermesConnector(); err == nil || !strings.Contains(err.Error(), "managed installs") {
		t.Errorf("managed: err = %v, want a refusal", err)
	}
	for _, tc := range cases {
		cfg := &Config{}
		cfg.Connectors.Hermes.Profiles = tc.profiles
		err := cfg.ValidateHermesConnector()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestHermesProfileNamesAndModes(t *testing.T) {
	cfg := &Config{}
	if cfg.HermesProfileNames() != nil || cfg.UsesMinProductVersion112Keys() != nil {
		t.Fatal("an absent connectors.hermes must keep the default-profile connector and need no 1.0.12 floor")
	}
	cfg.Connectors.Hermes.Profiles = map[string]HermesProfileConfig{"beta": {Mode: " Observe "}, "alpha": {}}
	if got := cfg.HermesProfileNames(); !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Fatalf("HermesProfileNames = %v", got)
	}
	if mode, ok := cfg.HermesProfileMode("beta"); !ok || mode != "observe" {
		t.Fatalf("beta mode = %q, %v", mode, ok)
	}
	if mode, ok := cfg.HermesProfileMode("alpha"); !ok || mode != "" {
		t.Fatalf("alpha mode = %q, %v", mode, ok)
	}
	if _, ok := cfg.HermesProfileMode("gamma"); ok {
		t.Fatal("gamma is not selected")
	}
	if got := cfg.UsesMinProductVersion112Keys(); !reflect.DeepEqual(got, []string{"connectors.hermes"}) {
		t.Fatalf("UsesMinProductVersion112Keys = %v", got)
	}
}

func TestHermesConnectorSchema(t *testing.T) {
	good := "config_version: 8\nconnectors:\n  hermes:\n    profiles:\n      alpha: {}\n      beta:\n        mode: observe\n"
	if err := ValidateV8SchemaBytes("test.yaml", []byte(good)); err != nil {
		t.Fatalf("schema refused a valid connectors.hermes: %v", err)
	}
	for name, bad := range map[string]string{
		"default":       "config_version: 8\nconnectors:\n  hermes:\n    profiles:\n      default: {}\n",
		"upper":         "config_version: 8\nconnectors:\n  hermes:\n    profiles:\n      Alpha: {}\n",
		"bad mode":      "config_version: 8\nconnectors:\n  hermes:\n    profiles:\n      alpha:\n        mode: enforce\n",
		"unknown field": "config_version: 8\nconnectors:\n  hermes:\n    profiles:\n      alpha:\n        rule_pack: strict\n",
		"unknown key":   "config_version: 8\nconnectors:\n  hermes:\n    named: [alpha]\n",
	} {
		if err := ValidateV8SchemaBytes("test.yaml", []byte(bad)); err == nil {
			t.Errorf("%s: schema accepted %q", name, bad)
		}
	}
}
