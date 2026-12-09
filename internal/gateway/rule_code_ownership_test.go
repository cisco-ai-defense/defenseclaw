// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

func TestRuleCodeOwnershipForReadsTheRegistries(t *testing.T) {
	cases := map[string]RuleCodeOwnership{
		"impact.sql_destructive_mutation": {Semantic: true, SemanticAlertOnly: true},
		"CMD-CHOWN-ROOT":                  {Semantic: true, AliasOf: "CMD-CHMOD-WORLD", SemanticAlertOnly: true},
		"CMD-PIPE-CURL": {Semantic: true, SemanticAlertOnly: true, SemanticStrictBlocksProven: true,
			Exact: true, ExactAlertOnly: true, ExactStrictBlocksProven: true},
		"CMD-PIPE-WGET": {Semantic: true, SemanticAlertOnly: true, SemanticStrictBlocksProven: true,
			Exact: true, ExactAlertOnly: true, ExactStrictBlocksProven: true},
		"PATH-ETC-PASSWD":            {SensitivePath: true},
		"CMD-NETCAT-LISTEN":          {},
		"PAGE-SCRIPT-SESSION-EGRESS": {CodeAlertOnly: true},
	}
	for id, want := range cases {
		if got := RuleCodeOwnershipFor(id); got != want {
			t.Errorf("RuleCodeOwnershipFor(%s) = %+v, want %+v", id, got, want)
		}
	}
	if got := RuleCodeOwnershipFor("credential.windows_lsass_memory_dump"); !got.Exact || !got.ExactDetectionOnly {
		t.Errorf("lsass dump contract = %+v, want an exact detection-only contract", got)
	}
	for category, action := range map[string]bool{"command": true, "c2": true, "secret": false, "trust-exploit": false} {
		if RuleActionCategory(category) != action {
			t.Errorf("RuleActionCategory(%s) = %v", category, !action)
		}
	}
}
