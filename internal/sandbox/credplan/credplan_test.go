// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package credplan

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestCredentialRefusalProviderGrammar(t *testing.T) {
	for _, c := range []struct{ provider, noun string }{
		{"openai", "an openai credential"}, {"anthropic", "an anthropic credential"}, {"amp", "an amp credential"},
		{"echo", "an echo credential"}, {"iris", "an iris credential"}, {"umbrella", "an umbrella credential"},
		{"bedrock", "a bedrock credential"}, {"github", "a github credential"}, {"claude-oauth", "a claude-oauth credential"},
		{"cursor", "a cursor credential"}, {"kiro", "a kiro credential"}, {"gemini", "a gemini credential"},
		{"credential", "a custom credential"},
	} {
		custom := c.provider == ProviderCustom
		profile := "defenseclaw-" + c.provider
		if custom {
			profile = ""
		}
		v := Refusal(config.SandboxAdminConfig{AllowedCredentials: []string{"allowed-provider"}}, profile, custom)
		if v == nil || !strings.Contains(v.Detail, "delivers "+c.noun+",") {
			t.Errorf("%s: refusal = %+v, want %q", c.provider, v, c.noun)
		}
	}
}

// allowed_credentials: the --llm credential's provider and any
// --credential binding must be allowed; [none] allows none; unset allows
// all.
func TestAllowedCredentials(t *testing.T) {
	for profile, provider := range map[string]string{
		profiles.ClaudeBedrockMantleID: "bedrock", profiles.CodexBedrockMantleID: "bedrock", profiles.BedrockMantleOpenAIID: "bedrock",
		profiles.AnthropicID: "anthropic", profiles.OpenCodeAnthropicID: "anthropic", profiles.CopilotAnthropicID: "anthropic",
		profiles.OpenAIID: "openai", profiles.OpenCodeOpenAIID: "openai", profiles.CopilotGitHubID: "github",
		profiles.ClaudeOAuthID: "claude-oauth", profiles.CursorID: "cursor", "": "",
	} {
		if got := Provider(profile); got != provider {
			t.Errorf("Provider(%q) = %q, want %q", profile, got, provider)
		}
	}
	only := func(names ...string) config.SandboxAdminConfig {
		return config.SandboxAdminConfig{AllowedCredentials: names}
	}
	for _, tc := range []struct {
		f       config.SandboxAdminConfig
		llm     string
		custom  bool
		refused bool
	}{
		{config.SandboxAdminConfig{}, profiles.AnthropicID, true, false},
		{only("bedrock"), profiles.ClaudeBedrockMantleID, false, false},
		{only("bedrock"), profiles.AnthropicID, false, true},
		{only("bedrock"), "", true, true},
		{only("bedrock", "credential"), "", true, false},
		{only(config.OpenShellCredentialsNone), "", false, false},
		{only(config.OpenShellCredentialsNone), profiles.ClaudeBedrockMantleID, false, true},
	} {
		v := Refusal(tc.f, tc.llm, tc.custom)
		if (v != nil) != tc.refused || (v != nil && (!v.Admin() || v.Constraint != "openshell.admin.allowed_credentials")) {
			t.Errorf("Refusal(%v, %q, %v) = %+v, want refused %v", tc.f.AllowedCredentials, tc.llm, tc.custom, v, tc.refused)
		}
	}
}

// The LLM plan takes only the profile's variables, each well-formed, and
// every required one; the backend's own refusal comes back as it is.
func TestPlanLLM(t *testing.T) {
	spec, _ := harness.Get("claudecode")
	vars := func(string) ([]Var, error) { return []Var{{Env: "ANTHROPIC_API_KEY", Required: true}}, nil }
	req := func(creds map[string]string) *sandboxapi.LLMCredential {
		return &sandboxapi.LLMCredential{Profile: profiles.AnthropicID, Credentials: creds}
	}
	if plan, err := PlanLLM(spec, nil, vars); plan != nil || err != nil {
		t.Fatalf("no --llm = %+v, %v", plan, err)
	}
	plan, err := PlanLLM(spec, req(map[string]string{"ANTHROPIC_API_KEY": "k"}), vars)
	if err != nil || plan.ProfileID != profiles.AnthropicID || plan.Credentials["ANTHROPIC_API_KEY"] != "k" || plan.Harness.ProfileID != profiles.AnthropicID {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	for name, creds := range map[string]map[string]string{
		"missing": nil, "foreign": {"ANTHROPIC_API_KEY": "k", "AWS_SECRET": "x"}, "multi-line": {"ANTHROPIC_API_KEY": "a\nb"},
	} {
		if _, err := PlanLLM(spec, req(creds), vars); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
	if _, err := PlanLLM(spec, &sandboxapi.LLMCredential{Profile: profiles.OpenAIID}, vars); err == nil {
		t.Fatal("planned a profile the harness does not support")
	}
	refused := sandboxapi.Errorf(sandboxapi.CodeImageUnavailable, "no binaries")
	if _, err := PlanLLM(spec, req(map[string]string{"ANTHROPIC_API_KEY": "k"}), func(string) ([]Var, error) { return nil, refused }); err != refused {
		t.Fatalf("the backend's refusal = %v", err)
	}
}
