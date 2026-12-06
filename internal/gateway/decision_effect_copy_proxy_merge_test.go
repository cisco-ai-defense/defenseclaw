// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

func TestCredentialCopySlotOnProxyMergeStaysUnique(t *testing.T) {
	const rule = "PATH-GIT-CREDS"
	catalog := RuleFinding{RuleID: rule, Title: "catalog", Severity: "CRITICAL", Proof: advisoryProof}
	copyProof := decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential,
		Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
		Flow: decide.FlowCopied, Source: decide.SourceEffects}
	copyFinding := RuleFinding{RuleID: rule, Severity: "HIGH", Proof: copyProof,
		proof: newFindingProof(findingProofEffect, rule, true)}
	joined := joinEffectFindings([]RuleFinding{catalog}, []RuleFinding{copyFinding})
	if len(joined) != 1 || !joined[0].legacyCopySlot {
		t.Fatalf("copy did not take the catalog slot: %+v", joined)
	}
	localRead := RuleFinding{RuleID: rule, Severity: "MEDIUM", Proof: advisoryProof, directLocalReadGrade: true}
	for _, reverse := range []bool{false, true} {
		var got []RuleFinding
		if reverse {
			got = mergeBoundedFindings([]RuleFinding{localRead}, joined)
		} else {
			got = mergeBoundedFindings(joined, []RuleFinding{localRead})
		}
		got = withEffectsFoldedIntoCall(got)
		if len(got) != 1 || got[0].Proof != copyProof || got[0].Severity != catalog.Severity {
			t.Errorf("reverse=%v: proxy merge lost unique strong copy: %+v", reverse, got)
		}
	}
	otherProfile := localRead
	otherProfile.profile = "another profile"
	if got := mergeBoundedFindings(joined, []RuleFinding{otherProfile}); len(got) != 2 {
		t.Errorf("a distinct profile was removed: %+v", got)
	}
	strong := RuleFinding{RuleID: rule, Severity: "CRITICAL"}
	strong.proof = newFindingProof(findingProofResolvedTarget, rule, true)
	for _, reverse := range []bool{false, true} {
		var got []RuleFinding
		if reverse {
			got = mergeBoundedFindings([]RuleFinding{strong}, joined)
		} else {
			got = mergeBoundedFindings(joined, []RuleFinding{strong})
		}
		if len(got) != 2 {
			t.Errorf("reverse=%v: an equally ranked stronger proof was removed: %+v", reverse, got)
		}
	}
	got := mergeBoundedFindings([]RuleFinding{joined[0], localRead}, joined)
	copySlots := 0
	for _, finding := range got {
		if finding.legacyCopySlot {
			copySlots++
		}
	}
	if len(got) != 2 || copySlots != 1 || got[0].Proof != copyProof ||
		got[1].Proof != localRead.Proof || !got[1].directLocalReadGrade {
		t.Errorf("a duplicate copy slot or lost independent read: %+v", got)
	}
}
