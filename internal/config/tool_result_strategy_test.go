// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestSemanticStrategyOnlyValidForToolResults(t *testing.T) {
	for _, strategy := range []string{"regex_and_semantic", "semantic_only"} {
		t.Run(strategy, func(t *testing.T) {
			raw := []byte("config_version: 8\nguardrail:\n  detection_strategy_tool_result: " + strategy + "\n")
			if err := ValidateV8SchemaBytes("config.yaml", raw); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfigSourceCheckedWithLayout("config.yaml", raw, false, false, true, "", "linux")
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Guardrail.DetectionStrategyToolResult; got != strategy {
				t.Errorf("tool_result strategy = %q, want %q", got, strategy)
			}
			if got := cfg.Guardrail.EffectiveStrategy("completion"); got != "regex_only" {
				t.Errorf("completion strategy = %q, want regex_only", got)
			}
			if err := ValidateV8SchemaBytes("config.yaml", []byte("config_version: 8\nguardrail:\n  detection_strategy_completion: "+strategy+"\n")); err == nil {
				t.Error("semantic strategy was accepted for completion")
			}
		})
	}
}

func TestSemanticToolResultUnsupportedPlatform(t *testing.T) {
	for _, strategy := range []string{"", "regex_and_semantic", "semantic_only"} {
		t.Run(strategy, func(t *testing.T) {
			raw := []byte("config_version: 8\nguardrail:\n  detection_strategy_tool_result: \"" + strategy + "\"\n")
			_, err := loadConfigSourceCheckedWithLayout("config.yaml", raw, false, false, true, "", "windows")
			if strategy == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "semantic tool-result settings are unsupported on windows") {
				t.Fatalf("expected actionable platform error, got %v", err)
			}
		})
	}
}

func TestSemanticThresholdAloneUnsupportedOnWindows(t *testing.T) {
	raw := []byte("config_version: 8\nguardrail:\n  semantic_tool_result_threshold: 0.5\n")
	_, err := loadConfigSourceCheckedWithLayout("config.yaml", raw, false, false, true, "", "windows")
	if err == nil || !strings.Contains(err.Error(), "semantic tool-result settings are unsupported on windows") {
		t.Fatalf("expected actionable platform error, got %v", err)
	}
}

func TestSemanticToolResultSettingsRefuseManagedProfiles(t *testing.T) {
	for _, field := range []string{"detection_strategy_tool_result: semantic_only", "semantic_tool_result_threshold: 0.5"} {
		raw := []byte("config_version: 8\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\nguardrail:\n  " + field + "\n")
		_, err := loadConfigSourceCheckedWithLayout("config.yaml", raw, false, false, true, "", "linux")
		if err == nil || !strings.Contains(err.Error(), "semantic tool-result settings require a per-user deployment") {
			t.Errorf("managed standalone with %s: got %v", field, err)
		}
	}
}

func TestToolResultStrategyRejectsLLMJudgeModes(t *testing.T) {
	for _, strategy := range []string{"regex_only", "regex_judge", "judge_first"} {
		raw := []byte("config_version: 8\nguardrail:\n  detection_strategy_tool_result: " + strategy + "\n")
		if err := ValidateV8SchemaBytes("config.yaml", raw); err == nil {
			t.Errorf("accepted LLM judge strategy %q for the semantic endpoint override", strategy)
		}
	}
}

func TestSemanticToolResultThreshold(t *testing.T) {
	for _, tt := range []struct {
		value string
		valid bool
	}{
		{"0", true}, {"0.9948902623", true}, {"1", true}, {"null", true},
		{"-0.1", false}, {"1.1", false}, {".nan", false},
		{"true", false}, {`"0.9"`, false}, {`""`, false}, {"[]", false},
	} {
		raw := []byte("config_version: 8\nguardrail:\n  semantic_tool_result_threshold: " + tt.value + "\n")
		// Range validation is platform independent. Use an explicit supported
		// target so native Windows tests do not mistake its platform refusal
		// for a threshold-range error.
		err := ValidateV8SchemaBytes("config.yaml", raw)
		if err == nil {
			_, err = loadConfigSourceCheckedWithLayout("config.yaml", raw, false, false, true, "", "linux")
		}
		if (err == nil) != tt.valid {
			t.Errorf("threshold %s: valid = %t, error = %v", tt.value, tt.valid, err)
		}
	}
}

func TestSemanticToolResultThresholdRejectsCoercedSource(t *testing.T) {
	for _, raw := range []string{
		"Guardrail:\n  Semantic_Tool_Result_Threshold: true\n",
		"guardrail:\n  semantic_tool_result_threshold: 0.9\n  Semantic_Tool_Result_Threshold: true\n",
		"guardrail.semantic_tool_result_threshold: true\n",
	} {
		source := []byte("config_version: 8\n" + raw)
		if _, err := LoadRuntimeV8FromBytes("config.yaml", source); err == nil {
			t.Errorf("accepted threshold through weak decoding: %s", raw)
		}
	}
}
