// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// GAP-2362, GAP-2397: an administrator's explain of a strictest meet names the
// rule pack each member scans with, and says that the meet's own values are a
// diagnostic projection, so a user in a strict and a default group is not read
// as if the strict pack were dropped.
func TestAddMeetMemberRulePacksNamesEveryMembersPack(t *testing.T) {
	strict, dev := &config.Config{}, &config.Config{}
	strict.Guardrail.RulePack = "strict"
	dev.Guardrail.RulePack = "default"
	set := &guardrailProfileSet{profiles: map[string]config.DerivedGuardrailProfile{
		"hm-strict": {Name: "hm-strict", Config: strict},
		"hm-dev":    {Name: "hm-dev", Config: dev},
	}}
	view := map[string]any{"rule_pack_dir": dev.EffectiveRulePackDirForConnector("claudecode")}
	addMeetMemberRulePacks(set, view, []string{"hm-dev", "hm-strict", "gone"}, "claudecode")

	packs, ok := view["member_rule_packs"].([]map[string]any)
	if !ok || len(packs) != 2 {
		t.Fatalf("member_rule_packs = %#v, want the two profiles of the set", view["member_rule_packs"])
	}
	want := map[string]string{
		"hm-strict": strict.EffectiveRulePackDirForConnector("claudecode"),
		"hm-dev":    dev.EffectiveRulePackDirForConnector("claudecode"),
	}
	for _, pack := range packs {
		name, _ := pack["profile"].(string)
		if dir, _ := pack["rule_pack_dir"].(string); dir != want[name] {
			t.Errorf("%s rule_pack_dir = %q, want %q", name, dir, want[name])
		}
	}
	if note, _ := view["note"].(string); note == "" {
		t.Error("the meet's values are not marked as a diagnostic projection")
	}

	empty := map[string]any{}
	addMeetMemberRulePacks(set, empty, []string{"gone"}, "claudecode")
	if len(empty) != 0 {
		t.Errorf("a meet with no known member changed the view: %#v", empty)
	}
}
