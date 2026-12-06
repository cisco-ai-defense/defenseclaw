// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// A later twin reading must not replace the stronger credential-copy proof
// after the effects lane has put it in the catalog finding's rule slot.
func TestCredentialCopyEffectKeepsLegacySlotThroughTwin(t *testing.T) {
	legacy := RuleFinding{
		RuleID: "PATH-GIT-CREDS", Title: "catalog", Severity: "CRITICAL",
		Confidence: 0.95, Evidence: "catalog evidence", Tags: []string{"credential"},
		LineNumber: 7, Proof: advisoryProof,
	}
	effect := RuleFinding{
		RuleID: "PATH-GIT-CREDS", Title: "effect", Severity: "CRITICAL", Confidence: 0.9,
		Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential,
			Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
			Flow: decide.FlowCopied, Source: decide.SourceEffects},
		proof: newFindingProof(findingProofEffect, "PATH-GIT-CREDS", true),
	}
	joined := joinEffectFindings([]RuleFinding{legacy}, []RuleFinding{effect})
	if len(joined) != 1 || joined[0].Proof != effect.Proof || joined[0].Title != legacy.Title ||
		joined[0].Evidence != legacy.Evidence || joined[0].Confidence != legacy.Confidence ||
		joined[0].LineNumber != legacy.LineNumber {
		t.Fatalf("credential-copy join lost a finding field or proof: %+v", joined)
	}
	got := withOverLimitTwinFindings(joined, []RuleFinding{legacy})
	if len(got) != 1 || got[0].Proof != effect.Proof || got[0].proof != effect.proof {
		t.Fatalf("later twin replaced the credential-copy proof: %+v", got)
	}
}
