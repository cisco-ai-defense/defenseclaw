// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"strings"
	"testing"
)

func TestCodexNativeReviewReadinessRequiresTheFailClosedFingerprint(t *testing.T) {
	const valid = `{"key":"test:pre_tool_use:0:0","currentHash":"with-policy","trustStatus":"trusted","enabled":true}`
	for _, tc := range []struct {
		name, hooks string
		ready       bool
	}{
		{"trusted fail-closed", valid, true},
		{"legacy hash", strings.Replace(valid, "with-policy", "without-policy", 1), false},
		{"modified", strings.Replace(valid, "trusted", "modified", 1), false},
		{"disabled", strings.Replace(valid, "true", "false", 1), false},
		{"missing", "", false},
		{"ambiguous", valid + "," + valid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := verifyCodexReviewProbe([]byte(`{"data":[{"hooks":[`+tc.hooks+`]}]}`), "test:pre_tool_use:0:0", "with-policy")
			if (got == nil) != tc.ready {
				t.Fatalf("ready=%t, want %t (%v)", got == nil, tc.ready, got)
			}
		})
	}
}
