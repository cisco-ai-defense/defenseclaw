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
		RuleID: "PATH-GIT-CREDS", Title: "effect", Severity: "HIGH", Confidence: 0.9,
		Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential,
			Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
			Flow: decide.FlowCopied, Source: decide.SourceEffects},
		proof: newFindingProof(findingProofEffect, "PATH-GIT-CREDS", true),
	}
	joined := joinEffectFindings([]RuleFinding{legacy}, []RuleFinding{effect})
	if len(joined) != 1 || joined[0].Proof != effect.Proof || joined[0].Title != legacy.Title ||
		joined[0].Evidence != legacy.Evidence || joined[0].Confidence != legacy.Confidence ||
		joined[0].LineNumber != legacy.LineNumber || joined[0].Severity != legacy.Severity {
		t.Fatalf("credential-copy join lost a finding field or proof: %+v", joined)
	}
	got := withOverLimitTwinFindings(joined, []RuleFinding{legacy})
	if len(got) != 1 || got[0].Proof != effect.Proof || got[0].proof != effect.proof {
		t.Fatalf("later twin replaced the credential-copy proof: %+v", got)
	}
}

func TestCredentialCopyEffectJoinIsSingularAcrossReadOrderAndProfile(t *testing.T) {
	legacy := RuleFinding{RuleID: "PATH-GIT-CREDS", Title: "catalog", Severity: "CRITICAL", Proof: advisoryProof}
	copyProof := decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential,
		Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
		Flow: decide.FlowCopied, Source: decide.SourceEffects}
	copyFinding := RuleFinding{RuleID: legacy.RuleID, Severity: "HIGH", Proof: copyProof,
		proof: newFindingProof(findingProofEffect, legacy.RuleID, true)}
	shown := copyFinding
	shown.Proof.Flow = decide.FlowShown
	otherHomeCopy := copyFinding
	otherHomeCopy.Proof.Target = decide.TargetOtherHomeCredential
	for _, tc := range []struct {
		name    string
		effects []RuleFinding
	}{
		{"copy then shown", []RuleFinding{copyFinding, shown}},
		{"shown then copy", []RuleFinding{shown, copyFinding}},
		{"two copies", []RuleFinding{copyFinding, copyFinding}},
		{"own and other home copies", []RuleFinding{copyFinding, otherHomeCopy}},
		{"other and own home copies", []RuleFinding{otherHomeCopy, copyFinding}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := joinEffectFindings([]RuleFinding{legacy}, tc.effects)
			if len(got) != 1 || got[0].Proof.Flow != decide.FlowCopied || got[0].Severity != legacy.Severity {
				t.Fatalf("copy effect duplicated or lost: %+v", got)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		legacy RuleFinding
	}{
		{"profile mismatch", func() RuleFinding { f := legacy; f.profile = "member-a"; return f }()},
		{"direct local grade", func() RuleFinding { f := legacy; f.directLocalReadGrade = true; return f }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := joinEffectFindings([]RuleFinding{tc.legacy}, []RuleFinding{copyFinding})
			if len(got) != 1 || got[0].Proof != tc.legacy.Proof {
				t.Fatalf("ineligible catalog reading did not fold the effect: %+v", got)
			}
		})
	}
}

func TestGitCredentialCopyTargetsHaveTheSameDecisionCell(t *testing.T) {
	tiers := []struct {
		deployment decide.Deployment
		tier       decide.Tier
	}{
		{decide.PerUser, decide.TierDefault},
		{decide.PerUser, decide.TierPermissive},
		{decide.PerUser, decide.TierStrict},
		{decide.Managed, decide.TierDefault},
		{decide.Managed, decide.TierStrict},
	}
	for _, tc := range tiers {
		decision := func(target decide.TargetClass) decide.Output {
			p := decide.Proof{Kind: decide.KindRead, Target: target,
				Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
				Flow: decide.FlowCopied, Source: decide.SourceEffects}
			return decide.Decide(decide.Input{
				Findings:   []decide.Finding{{RuleID: "PATH-GIT-CREDS", Severity: decide.SevCritical, Proof: p}},
				Deployment: tc.deployment, Levels: decide.TierLevels(tc.tier),
				Tier: func() decide.Tier { return tc.tier },
			})
		}
		own, other := decision(decide.TargetCredential), decision(decide.TargetOtherHomeCredential)
		if own.Action != other.Action || own.Severity != other.Severity {
			t.Errorf("%v/%v: own %s/%s, other %s/%s", tc.deployment, tc.tier,
				own.Action, own.Severity, other.Action, other.Severity)
		}
	}
}
