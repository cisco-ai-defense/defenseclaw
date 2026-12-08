// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

func TestCredentialCopySlotSurvivesLaterDirectRead(t *testing.T) {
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
	for _, keepWholeGrade := range []bool{false, true} {
		got := withSimpleCommandFindingsAtGrade(joined, []RuleFinding{localRead}, keepWholeGrade)
		if len(got) != 1 || got[0].Proof != copyProof || got[0].Severity != catalog.Severity {
			t.Errorf("keepWholeGrade=%v: later direct read lowered copy: %+v", keepWholeGrade, got)
		}
	}
}
