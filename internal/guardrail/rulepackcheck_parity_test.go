// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"path/filepath"
	"sort"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/rulepackcheck"
)

func TestRulePackCheckDefaultJudgeFindingIDsMatchEmbeddedDefaults(t *testing.T) {
	rp, err := loadEmbeddedRulePack()
	if err != nil {
		t.Fatal(err)
	}
	got := rulepackcheck.DefaultJudgeFindingIDs()
	if len(got) != len(rp.JudgeConfigs) {
		t.Fatalf("judge count = %d, want %d", len(got), len(rp.JudgeConfigs))
	}
	for name, judge := range rp.JudgeConfigs {
		var want []string
		for _, cat := range judge.Categories {
			want = append(want, cat.FindingID)
		}
		sort.Strings(want)
		have := append([]string(nil), got[name]...)
		sort.Strings(have)
		if len(have) != len(want) {
			t.Errorf("judge %s finding_ids = %v, want %v", name, have, want)
			continue
		}
		for i := range want {
			if have[i] != want[i] {
				t.Errorf("judge %s finding_id[%d] = %q, want %q", name, i, have[i], want[i])
			}
		}
	}
}

func TestRulePackCheckMatchesGuardrailValidatorOnPacks(t *testing.T) {
	dirs := []string{
		filepath.Join("..", "..", "policies", "guardrail", "default"),
		filepath.Join("..", "..", "policies", "guardrail", "strict"),
		filepath.Join("..", "..", "policies", "guardrail", "permissive"),
		filepath.Join("..", "..", "cmd", "defenseclaw-hook", "testdata", "outage-packs", "default"),
		filepath.Join("..", "..", "cmd", "defenseclaw-hook", "testdata", "outage-packs", "permissive"),
		filepath.Join("..", "..", "cmd", "defenseclaw-hook", "testdata", "outage-packs", "strict"),
		filepath.Join("..", "..", "cmd", "defenseclaw-hook", "testdata", "outage-packs", "bad-cel"),
	}
	for _, dir := range dirs {
		t.Run(dir, func(t *testing.T) {
			gDigest, gPosture, gErr := validateCustomRulePack(dir)
			lDigest, lPosture, lErr := rulepackcheck.ValidateCustomRulePack(dir)
			if (gErr == nil) != (lErr == nil) {
				t.Fatalf("err mismatch: guardrail=%v rulepackcheck=%v", gErr, lErr)
			}
			if gDigest != lDigest || gPosture != lPosture {
				t.Fatalf("result mismatch: guardrail=(%q, %q) rulepackcheck=(%q, %q)", gDigest, gPosture, lDigest, lPosture)
			}
		})
	}
}
