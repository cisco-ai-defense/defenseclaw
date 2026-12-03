// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxModelRouteBindsOnlyTheSelectedProvider(t *testing.T) {
	for _, tc := range []struct {
		name, harness, profile, host, envName string
	}{
		{"Claude Code Anthropic", "claudecode", profiles.AnthropicID, "api.anthropic.com", "ANTHROPIC_API_KEY"},
		{"Codex OpenAI", "codex", profiles.OpenAIID, "api.openai.com", "OPENAI_API_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eff := resolvedNetwork(t, "strict", tc.harness)
			secret := "private-model-key-canary"
			route, err := ModelRouteForLLM(eff, &credplan.LLM{ProfileID: tc.profile,
				Credentials: map[string]string{tc.envName: secret}})
			if err != nil || !route.valid() {
				t.Fatalf("model route = %+v, %v", route, err)
			}
			plan := renderFixture(t)
			plan.Model = route
			out, err := Render(eff, plan)
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Egress map[string]struct {
					Destinations []string `toml:"destinations"`
					Secret       struct {
						Ref string `toml:"ref"`
					} `toml:"secret"`
				} `toml:"egress"`
				Agent struct {
					Env map[string]string `toml:"env"`
				} `toml:"agent"`
			}
			if err := toml.Unmarshal([]byte(out.TOML), &parsed); err != nil {
				t.Fatal(err)
			}
			model := parsed.Egress["model"]
			_, agentHasSecretName := parsed.Agent.Env[tc.envName]
			if len(parsed.Egress) != 1 || len(model.Destinations) != 1 || model.Destinations[0] != tc.host ||
				model.Secret.Ref != "env://"+tc.envName || agentHasSecretName ||
				strings.Contains(out.TOML+out.Policy, secret) {
				t.Fatalf("model route escaped its host or exposed the secret: route=%+v agent key present=%v", model, agentHasSecretName)
			}
			for _, rule := range []string{`@id("model_connect")`, `@id("model_request")`,
				`context.input.host == "` + tc.host + `" && context.input.port == 443`} {
				if !strings.Contains(out.Policy, rule) {
					t.Fatalf("model policy missing %s", rule)
				}
			}
		})
	}
}

func TestBoxModelRouteRefusesUnsupportedOrUnboundCredentials(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "claudecode")
	for _, llm := range []*credplan.LLM{
		{ProfileID: profiles.ClaudeOAuthID, Credentials: map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "canary"}},
		{ProfileID: profiles.ClaudeBedrockMantleID, Credentials: map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "canary"}},
		{ProfileID: profiles.AnthropicID, Credentials: map[string]string{}},
		{ProfileID: profiles.AnthropicID, Credentials: map[string]string{"OPENAI_API_KEY": "canary"}},
		{ProfileID: profiles.AnthropicID, Credentials: map[string]string{"ANTHROPIC_API_KEY": "canary", "EXTRA": "canary"}},
	} {
		if route, err := ModelRouteForLLM(eff, llm); route != nil || !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
			t.Fatalf("unsupported %s credentials = %+v, %v", llm.ProfileID, route, err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Sandbox.Admin.EgressBlock = []string{"api.anthropic.com"}
	blocked, violations, err := packs.Resolve(cfg, packs.Flags{Pack: "balanced", Harness: "claudecode"})
	if err != nil || len(violations) != 0 {
		t.Fatalf("resolve admin model block = %v, %+v", err, violations)
	}
	if route, err := ModelRouteForLLM(blocked, &credplan.LLM{ProfileID: profiles.AnthropicID,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "canary"}}); route != nil || err == nil {
		t.Fatalf("admin-blocked endpoint route = %+v, %v", route, err)
	}
	allowedRoute, err := ModelRouteForLLM(eff, &credplan.LLM{ProfileID: profiles.AnthropicID,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "canary"}})
	if err != nil {
		t.Fatal(err)
	}
	blockedPlan := renderFixture(t)
	blockedPlan.Model = allowedRoute
	if _, err := Render(blocked, blockedPlan); err == nil {
		t.Fatal("render accepted a model route after the admin floor changed")
	}
	plan := renderFixture(t)
	plan.Model = &ModelRoute{}
	if _, err := Render(resolvedNetwork(t, "balanced", "codex"), plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("zero model route = %v", err)
	}
}
