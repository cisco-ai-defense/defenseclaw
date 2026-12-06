//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
)

// This contract uses reflection so the same named cases compile and fail on
// the predecessor, where LaunchPlan has no model route at all.
func TestRenderBoxModelContract(t *testing.T) {
	for _, tc := range []struct{ harness, profile, host, key, placement, header string }{
		{"claudecode", profiles.AnthropicID, "api.anthropic.com", "ANTHROPIC_API_KEY", "header", "x-api-key"},
		{"codex", profiles.OpenAIID, "api.openai.com", "OPENAI_API_KEY", "", ""},
	} {
		for _, tier := range []string{"open", "balanced", "strict"} {
			t.Run(tc.harness+"/"+tier, func(t *testing.T) {
				plan := renderFixture(t)
				modelField := reflect.ValueOf(&plan).Elem().FieldByName("Model")
				if !modelField.IsValid() || modelField.Kind() != reflect.Pointer {
					t.Fatal("Box launch plan cannot declare a scoped model route")
				}
				model := reflect.New(modelField.Type().Elem())
				helper := filepath.Join(t.TempDir(), "defenseclaw")
				if err := os.WriteFile(helper, []byte("fixture"), 0o700); err != nil {
					t.Fatal(err)
				}
				model.Elem().FieldByName("ProfileID").SetString(tc.profile)
				model.Elem().FieldByName("HelperExecutable").SetString(helper)
				model.Elem().FieldByName("MainAPIPort").SetInt(51875)
				modelField.Set(model)
				out, err := Render(resolvedNetwork(t, tier, tc.harness), plan)
				if err != nil {
					t.Fatal(err)
				}
				for _, required := range []string{
					"box.secret-source.v1", "defenseclaw://" + tc.key,
					"{ref}", filepath.Join(plan.Files.PrivateDir, "helper.cred"),
					`@id("model_request")`, `context.input.host == "` + tc.host + `"`,
				} {
					if !strings.Contains(out.TOML+out.Policy, required) {
						t.Fatalf("model route lacks %q", required)
					}
				}
				if strings.Contains(out.TOML, "env://") || strings.Contains(out.TOML, "fixture-model-secret") {
					t.Fatal("model route embedded a host credential")
				}
				var route struct {
					Egress map[string]struct {
						Destinations []string `toml:"destinations"`
						Secret       struct {
							Ref       string `toml:"ref"`
							Env       string `toml:"env"`
							Placement string `toml:"placement"`
							Header    string `toml:"header"`
							Prefix    string `toml:"prefix"`
						} `toml:"secret"`
					} `toml:"egress"`
				}
				if err := toml.Unmarshal([]byte(out.TOML), &route); err != nil {
					t.Fatal(err)
				}
				gotModel := route.Egress["model"]
				if len(gotModel.Destinations) != 1 || gotModel.Destinations[0] != tc.host ||
					gotModel.Secret.Ref != "defenseclaw://"+tc.key || gotModel.Secret.Env != tc.key ||
					gotModel.Secret.Placement != tc.placement || gotModel.Secret.Header != tc.header ||
					gotModel.Secret.Prefix != "" {
					t.Fatalf("model credential placement changed for %s", tc.profile)
				}
			})
		}
	}
}
