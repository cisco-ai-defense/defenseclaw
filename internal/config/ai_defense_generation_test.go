// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestLoadEnvConfigReadsTheAIDefenseGeneration(t *testing.T) {
	const endpoint = `"cisco_ai_defense_endpoint": "https://us.api.inspect.aidefense.security.cisco.com"`
	for name, tc := range map[string]struct{ body, want string }{
		"absent is 1.0":  {`{` + endpoint + `}`, ""},
		"2":              {`{` + endpoint + `, "ai_defense_generation": "2"}`, AIDefenseGeneration2},
		"2 with spaces":  {`{` + endpoint + `, "ai_defense_generation": " 2 "}`, AIDefenseGeneration2},
		"1":              {`{` + endpoint + `, "ai_defense_generation": "1"}`, ""},
		"number is 1.0":  {`{` + endpoint + `, "ai_defense_generation": 2}`, ""},
		"unknown is 1.0": {`{` + endpoint + `, "ai_defense_generation": "3"}`, ""},
		"null is 1.0":    {`{` + endpoint + `, "ai_defense_generation": null}`, ""},
		"garbage is 1.0": {`{` + endpoint + `, "ai_defense_generation": {"x": 1}}`, ""},
	} {
		env, err := LoadEnvConfig(writeEnvConfig(t, t.TempDir(), "env_config.json", tc.body))
		if err != nil {
			t.Fatalf("%s: LoadEnvConfig: %v", name, err)
		}
		if env.AIDefenseGeneration != tc.want || env.Endpoint == "" {
			t.Errorf("%s: generation = %q endpoint = %q, want %q", name, env.AIDefenseGeneration, env.Endpoint, tc.want)
		}
	}
	// A bad endpoint fails the whole file, generation included.
	env, err := LoadEnvConfig(writeEnvConfig(t, t.TempDir(), "env_config.json", `{"ai_defense_generation": "2"}`))
	if err == nil || env.AIDefenseGeneration != "" {
		t.Fatalf("missing endpoint = %+v, %v; want an error and no generation", env, err)
	}
}

func TestAIDefense2NeedsSecureClientAndGeneration2(t *testing.T) {
	secureClient := func(generation string) *Config {
		cfg := &Config{DeploymentMode: "managed_enterprise"}
		cfg.CiscoAIDefense.SetAIDefenseGeneration(generation)
		return cfg
	}
	if !secureClient(AIDefenseGeneration2).SecureClientIntegration() {
		t.Fatal("fixture does not resolve to Secure Client")
	}
	if !secureClient(AIDefenseGeneration2).AIDefense2() {
		t.Fatal("Secure Client with generation 2 is not AI Defense 2.0")
	}
	for name, cfg := range map[string]*Config{
		"nil":                   nil,
		"OSS with generation 2": func() *Config { c := &Config{}; c.CiscoAIDefense.SetAIDefenseGeneration("2"); return c }(),
		"standalone": func() *Config {
			c := &Config{DeploymentMode: "managed_enterprise"}
			c.Enterprise.Profile = "standalone"
			c.CiscoAIDefense.SetAIDefenseGeneration("2")
			return c
		}(),
		"Secure Client, absent": secureClient(""),
		"Secure Client, other":  secureClient("3"),
	} {
		if cfg.AIDefense2() {
			t.Errorf("%s: AIDefense2 = true", name)
		}
	}
}
func TestAIDefenseGenerationSurvivesDeepCopy(t *testing.T) {
	cfg := &Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.SetAIDefenseGeneration(AIDefenseGeneration2)
	clone, err := cfg.DeepCopy()
	if err != nil || !clone.AIDefense2() {
		t.Fatalf("generation lost in clone: %v", err)
	}
}
