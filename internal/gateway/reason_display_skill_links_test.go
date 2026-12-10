// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// A call refused because a path it names could not be placed, or because it
// reaches more skill folders through links than are read, showed the agent
// and the notification the audit record (ASSET-POLICY reason_code=... asset_name=skill-links),
// which read like a broken hook and named no cause (rel-1-0-10:GAP-2356).
// The text says what could not be read, in the organization-policy sentence
// on a standalone enterprise host, and does not name skill-links as a skill.
// Secure Client (managedEnterpriseActive) stays byte-identical.
func TestReasonSkillLinksRefusalSaysWhatCouldNotBeRead(t *testing.T) {
	previousManaged, previousStandalone := managedEnterpriseActive.Load(), standaloneEnterpriseActive.Load()
	t.Cleanup(func() {
		managedEnterpriseActive.Store(previousManaged)
		standaloneEnterpriseActive.Store(previousStandalone)
	})
	for source, want := range map[string]string{
		"skill-links-unproven":  "a path in this call could not be placed",
		"skill-links-truncated": "reaches more skill folders through links than are read",
	} {
		decision := runtimeAssetDisableBlockDecision("skill", "skill-links", "claudecode", "skill_folder", "detail", source)
		decision.RegistryStatus = "unknown"
		reason := assetPolicyResponseReason(decision)
		for _, standalone := range []bool{false, true} {
			managedEnterpriseActive.Store(false)
			standaloneEnterpriseActive.Store(standalone)
			block := agentVerdictReason("block", reason, reason, redaction.SinkPolicyDefault)
			note := notificationDisplayReason(reason, redaction.SinkPolicyDefault)
			for _, got := range []string{block, note} {
				if !strings.Contains(got, want) {
					t.Errorf("%s standalone=%t: %q does not say what could not be read", source, standalone, got)
				}
				if strings.Contains(got, "reason_code=") || strings.Contains(got, "skill skill-links") {
					t.Errorf("%s standalone=%t: %q shows the record", source, standalone, got)
				}
			}
			if standalone && !strings.Contains(block, "organization") {
				t.Errorf("%s: standalone enterprise block text is not the organization-policy sentence: %q", source, block)
			}
		}
		// Secure Client keeps its pinned displayReason unchanged.
		managedEnterpriseActive.Store(true)
		standaloneEnterpriseActive.Store(false)
		if got := agentVerdictReason("block", reason, "pinned-sc-display", redaction.SinkPolicyDefault); got != "pinned-sc-display" {
			t.Errorf("%s secure-client: got %q, want pinned-sc-display", source, got)
		}
	}
}
