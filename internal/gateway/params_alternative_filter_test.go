// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"reflect"
	"slices"
	"testing"
)

func TestParamsAlternativeDropsOnlyUnprovenLimits(t *testing.T) {
	input := []RuleFinding{
		{RuleID: evaluationLimitRuleID, Severity: "MEDIUM"},
		{RuleID: evaluationLimitRuleID, Severity: "CRITICAL", Evidence: "state " + partialStateWriteReason},
		{RuleID: parseFailureRuleID, Severity: "LOW"},
		{RuleID: parseFailureRuleID, Severity: "CRITICAL", Title: argvBodyUncheckedTitle},
		{RuleID: "persistence.ssh_authorized_keys_command", Severity: "CRITICAL"},
	}
	got := paramsAlternativeProven(slices.Clone(input))
	want := []RuleFinding{input[1], input[3], input[4]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("alternative proof filter = %#v, want %#v", got, want)
	}
}
