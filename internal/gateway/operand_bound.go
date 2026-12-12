// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "slices"

func mergeBoundedFindings(findings, more []RuleFinding) []RuleFinding {
	for _, finding := range more {
		identical := func(f RuleFinding) bool {
			return f.RuleID == finding.RuleID && f.profile == finding.profile &&
				f.Severity == finding.Severity && f.Proof == finding.Proof
		}
		if slices.ContainsFunc(findings, identical) {
			continue
		}
		// A proved credential copy has already taken this rule's catalog
		// slot. Proxy fallback readings can add a weaker copy of the same
		// rule after that join; keep the one strong copy decision.
		merged := false
		if finding.legacyCopySlot {
			for i, prior := range findings {
				if credentialCopySlotDominates(finding, prior) {
					findings[i] = finding
					merged = true
					break
				}
			}
		}
		if merged {
			continue
		}
		if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
			return credentialCopySlotDominates(f, finding)
		}) {
			findings = append(findings, finding)
		}
	}
	return findings
}

func credentialCopySlotDominates(slot, other RuleFinding) bool {
	if !slot.legacyCopySlot || slot.RuleID != other.RuleID || slot.profile != other.profile ||
		isEffectFinding(other) || other.floorRaiseOnly {
		return false
	}
	_, slotGrade := verdictSeverity(slot)
	_, otherGrade := verdictSeverity(other)
	return findingEnforcementRank(slot) > findingEnforcementRank(other) && slotGrade >= otherGrade
}
