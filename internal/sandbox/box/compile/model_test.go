//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestRenderBoxModelUsesScopedHostSecretSource(t *testing.T) {
	for _, tc := range []struct {
		name, harness, profile, destination, key, header string
	}{
		{"claude code anthropic", "claudecode", profiles.AnthropicID, "api.anthropic.com", "ANTHROPIC_API_KEY", "x-api-key"},
		{"codex openai", "codex", profiles.OpenAIID, "api.openai.com", "OPENAI_API_KEY", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tier := range []string{"open", "balanced", "strict"} {
				t.Run(tier, func(t *testing.T) {
					t.Setenv(tc.key, "fixture-model-secret")
					plan := renderFixture(t)
					helper := filepath.Join(t.TempDir(), "defenseclaw")
					if err := os.WriteFile(helper, []byte("fixture"), 0o700); err != nil {
						t.Fatal(err)
					}
					plan.Model = &ModelRoute{ProfileID: tc.profile, HelperExecutable: helper, MainAPIPort: 51875}
					eff := resolvedNetwork(t, tier, tc.harness)
					out, err := Render(eff, plan)
					if err != nil {
						t.Fatal(err)
					}
					var decoded struct {
						Experimental struct {
							SecretSources bool `toml:"secret-sources"`
						} `toml:"experimental-features"`
						SecretSource map[string]tomlSecretSource `toml:"secret-source"`
						Egress       map[string]tomlEgress       `toml:"egress"`
					}
					if err := toml.Unmarshal([]byte(out.TOML), &decoded); err != nil {
						t.Fatal(err)
					}
					source := decoded.SecretSource["defenseclaw"]
					route := decoded.Egress["model"]
					if !decoded.Experimental.SecretSources || source.Protocol != "box.secret-source.v1" ||
						len(source.Command) != 11 || source.Command[0] != helper || source.Command[3] != "--credential-file" ||
						source.Command[4] != filepath.Join(plan.Files.PrivateDir, "helper.cred") || source.Command[6] != "bx-0123456789ab" ||
						source.Command[8] != "51875" || source.Command[10] != "{ref}" ||
						len(source.Reads) != 1 || source.Reads[0] != source.Command[4] || len(source.Deny) != 1 || source.Deny[0] != plan.Files.PrivateDir ||
						len(route.Destinations) != 1 || route.Destinations[0] != tc.destination ||
						route.Secret.Ref != "defenseclaw://"+tc.key || route.Secret.Env != tc.key || route.Secret.Header != tc.header {
						t.Fatalf("model route did not bind one scoped helper, source=%+v route=%+v", source, route)
					}
					if strings.Contains(out.TOML, "env://") || strings.Contains(out.TOML, "fixture-model-secret") ||
						strings.Count(out.Policy, `@id("model_request")`) != 1 ||
						!strings.Contains(out.Policy, `context.input.host == "`+tc.destination+`" && context.input.port == 443`) {
						t.Fatal("model route lost its distinct decision or embedded a raw key")
					}
					if strings.Contains(out.Policy, `@id("allowed_requests")`) &&
						!strings.Contains(out.Policy, `context.input.host != "`+tc.destination+`"`) {
						t.Fatal("general HTTP permit can mask the model request decision")
					}
				})
			}
		})
	}
}

func TestRenderBoxModelRefusesUnsupportedProfilesAndUntrustedHelper(t *testing.T) {
	for _, tc := range []struct {
		name, profile string
		edit          func(*LaunchPlan)
	}{
		{"bedrock", profiles.ClaudeBedrockMantleID, nil},
		{"oauth", profiles.ClaudeOAuthID, nil},
		{"missing helper", profiles.OpenAIID, func(p *LaunchPlan) { p.Model.HelperExecutable = filepath.Join(t.TempDir(), "absent") }},
		{"linked helper", profiles.OpenAIID, func(p *LaunchPlan) {
			linked := filepath.Join(t.TempDir(), "linked")
			if err := os.Symlink(p.Model.HelperExecutable, linked); err != nil {
				t.Fatal(err)
			}
			p.Model.HelperExecutable = linked
		}},
		{"helper granted to agent", profiles.OpenAIID, func(p *LaunchPlan) {
			p.Files.Executables = append(p.Files.Executables, p.Model.HelperExecutable)
		}},
		{"helper in writable workspace", profiles.OpenAIID, func(p *LaunchPlan) {
			p.Model.HelperExecutable = filepath.Join(p.Files.Workspace, "helper")
			if err := os.WriteFile(p.Model.HelperExecutable, []byte("fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"invalid port", profiles.OpenAIID, func(p *LaunchPlan) { p.Model.MainAPIPort = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := renderFixture(t)
			helper := filepath.Join(t.TempDir(), "defenseclaw")
			if err := os.WriteFile(helper, []byte("fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
			plan.Model = &ModelRoute{ProfileID: tc.profile, HelperExecutable: helper, MainAPIPort: 51875}
			if tc.edit != nil {
				tc.edit(&plan)
			}
			if _, err := Render(resolvedNetwork(t, "balanced", "codex"), plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("unsafe model route = %v", err)
			}
		})
	}
}
