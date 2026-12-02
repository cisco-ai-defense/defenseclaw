// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"regexp"
	"testing"
)

// A shadow-only lane's refusal names no release: the text outlives the build
// it was written in, so 1.0.11 and 1.0.12 users must not be told "1.0.10".
func TestShadowOnlyRefusalsNameNoRelease(t *testing.T) {
	release := regexp.MustCompile(`\b1\.0\.\d+\b`)
	cases := map[string]error{
		"cascade.validateCascade": (CascadeConfig{Lanes: CascadeLaneValues{CascadeLaneSecretFlow: "on"}}).validateCascade(),
		"judge.intent_scope":      JudgeConfig{IntentScope: "alert"}.ValidateIntentScope(),
	}
	cfg := &Config{}
	cfg.Guardrail.Cascade.Lanes = CascadeLaneValues{CascadeLaneSecretFlow: "on"}
	cases["ValidateCascade"] = cfg.ValidateCascade(false)
	for name, err := range cases {
		if err == nil {
			t.Errorf("%s: no refusal, the shadow-only rule must stay", name)
			continue
		}
		if name == "judge.intent_scope" && regexp.MustCompile(`\bGAP-\d+\b`).MatchString(err.Error()) {
			t.Errorf("%s: refusal includes internal references: %v", name, err)
		}
		if loc := release.FindString(err.Error()); loc != "" {
			t.Errorf("%s: names release %q: %v", name, loc, err)
		}
	}
	// Benign twin: shadow stays accepted.
	if err := (CascadeConfig{Lanes: CascadeLaneValues{CascadeLaneSecretFlow: "shadow"}}).validateCascade(); err != nil {
		t.Errorf("secret_flow shadow refused: %v", err)
	}
}
