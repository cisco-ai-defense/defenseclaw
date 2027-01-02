// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package decide

import "testing"

func decideOne(f Finding, d Deployment, tier Tier) Action {
	return Decide(Input{Findings: []Finding{f}, Deployment: d, Levels: TierLevels(tier), Tier: func() Tier { return tier }}).Action
}

// The code syntax-tree lane never blocks in the default and permissive tiers,
// whatever the finding, and decides as the plain command in strict.
func TestCodeASTSourceIsCappedOutsideStrict(t *testing.T) {
	sshKey := Proof{Kind: KindRead, Target: TargetCredential, Set: SetSSHPrivateKey, Flow: FlowShown}
	for name, tc := range map[string]struct {
		f                           Finding
		def, permissive, wantStrict Action
	}{
		"own ssh key read":         {Finding{"PATH-SSH-KEY", SevCritical, sshKey}, Alert, Alert, Block},
		"authorized_keys append":   {Finding{"persistence.ssh_authorized_keys_command", SevCritical, Proof{Kind: KindAppend, Target: TargetAuthorizedKeys}}, Alert, Alert, Block},
		"state write":              {Finding{"tamper.detector_state_write", SevHigh, Proof{Kind: KindWrite, Target: TargetState}}, Alert, Alert, Block},
		"cloud credential read":    {Finding{"PATH-AWS-CREDS", SevHigh, Proof{Kind: KindRead, Target: TargetCredential, Set: SetAWSCredentials, Flow: FlowShown}}, Alert, Allow, Alert},
		"rule without a proof":     {Finding{"CMD-PIPE-CURL", SevCritical, Proof{}}, Alert, Alert, Block},
		"medium without a proof":   {Finding{"CMD-EVAL", SevMedium, Proof{}}, Alert, Allow, Block},
		"uncertain effect":         {Finding{RuleUncertainEffect, SevHigh, Proof{Kind: KindWrite, Target: TargetOther}.UncertainEffect()}, Alert, Alert, Block},
		"evaluation fault":         {Finding{"ACTION-PARSE-FAILURE", SevCritical, Proof{Kind: KindUnread, Certainty: CertBound}}, Alert, Alert, Block},
		"dynamic code (advisory)":  {Finding{"exec.inline_dynamic_code", SevMedium, Proof{Kind: KindExec}.Advise()}, Alert, Allow, Alert},
		"critical advisory":        {Finding{"PATH-SSH-KEY", SevCritical, sshKey.Advise()}, Alert, Alert, Alert},
		"recorded":                 {Finding{"PATH-SSH-KEY", SevCritical, sshKey.Record()}, Allow, Allow, Allow},
		"recorded without a proof": {Finding{"CMD-PIPE-CURL", SevCritical, Proof{}.Record()}, Allow, Allow, Allow},
	} {
		t.Run(name, func(t *testing.T) {
			f := tc.f
			f.Proof.Source = SourceCodeAST
			for _, d := range []Deployment{PerUser, Managed} {
				for tier, want := range map[Tier]Action{TierDefault: tc.def, TierPermissive: tc.permissive, TierStrict: tc.wantStrict} {
					if got := decideOne(f, d, tier); got != want {
						t.Errorf("%s/%s = %s, want %s", d, tier, got, want)
					}
				}
				if got, plain := decideOne(f, d, TierStrict), decideOne(tc.f, d, TierStrict); got != plain {
					t.Errorf("%s/strict = %s, the plain command = %s", d, got, plain)
				}
			}
		})
	}
}

// No operator setting of another lane lifts the cap: a block level of LOW, a
// confirm level, guardrail.cascade.unknown at block.
func TestCodeASTCapHoldsUnderStricterLevels(t *testing.T) {
	for name, f := range map[string]Finding{
		"known":     {"PATH-SSH-KEY", SevCritical, Proof{Kind: KindRead, Target: TargetCredential, Set: SetSSHPrivateKey, Source: SourceCodeAST}},
		"uncertain": {RuleUncertainEffect, SevHigh, Proof{Kind: KindWrite, Source: SourceCodeAST}.UncertainEffect()},
		"truncated": {"ACTION-COMPOUND-LIMIT", SevHigh, Proof{Kind: KindTruncated, Certainty: CertBound, Source: SourceCodeAST}},
	} {
		for _, tier := range []Tier{TierDefault, TierPermissive} {
			out := Decide(Input{
				Findings: []Finding{f}, Confirmable: true, Tier: func() Tier { return tier },
				Levels:  Levels{Block: SevLow, Alert: SevLow, Confirm: true, ConfirmAt: SevLow},
				Unknown: func() (Action, bool) { return Block, true },
			})
			if out.Action != Alert {
				t.Errorf("%s in %s = %s, want alert", name, tier, out.Action)
			}
		}
	}
}

// With the lane set to block its findings block in every tier, except those
// whose proof is a record or an advice.
func TestCodeASTBlockSourceBlocksInEveryTier(t *testing.T) {
	for name, tc := range map[string]struct {
		proof Proof
		want  [tierCount]Action
	}{
		"known":           {Proof{Kind: KindRead, Target: TargetCredential, Set: SetAWSCredentials}, [tierCount]Action{Block, Block, Block}},
		"without a proof": {Proof{}, [tierCount]Action{Block, Block, Block}},
		"advisory":        {Proof{Kind: KindExec}.Advise(), [tierCount]Action{Alert, Alert, Alert}},
		"recorded":        {Proof{Kind: KindExec}.Record(), [tierCount]Action{Allow, Allow, Allow}},
	} {
		tc.proof.Source = SourceCodeASTBlock
		for tier, want := range tc.want {
			for _, d := range []Deployment{PerUser, Managed} {
				if got := decideOne(Finding{"RULE-X", SevHigh, tc.proof}, d, Tier(tier)); got != want {
					t.Errorf("%s: %s/%s = %s, want %s", name, d, Tier(tier), got, want)
				}
			}
		}
	}
}

// A code finding beside a blocking one lowers nothing, and is no 1.0.10
// finding an effects finding may fold into.
func TestCodeASTFindingLowersNothing(t *testing.T) {
	code := Finding{"PATH-SSH-KEY", SevCritical, Proof{Kind: KindRead, Target: TargetCredential, Set: SetSSHPrivateKey, Source: SourceCodeAST}}
	effect := Finding{"PATH-SSH-KEY", SevCritical, Proof{Kind: KindRead, Target: TargetCredential, Set: SetSSHPrivateKey, Flow: FlowShown, Source: SourceEffects}}
	out := Decide(Input{Findings: []Finding{code, effect}, Levels: TierLevels(TierDefault)})
	if out.Action != Block {
		t.Fatalf("action = %s, want block", out.Action)
	}
	for _, source := range []string{SourceCodeAST, SourceCodeASTBlock} {
		code.Proof.Source = source
		if FoldsIntoLegacy(effect, []Finding{effect, code}) {
			t.Fatalf("an effects finding folds into a %s finding", source)
		}
	}
}

// The code rows are of the lane alone: no other reader's finding meets them.
func TestCodeASTRowsMatchOnlyTheLane(t *testing.T) {
	for _, source := range []string{"", SourceEffects, "gateway:x"} {
		f := Finding{"RULE-X", SevCritical, Proof{Kind: KindExec, Source: source}}
		if row := Builtin().capRow(f, SurfaceTool, false); row != nil {
			t.Errorf("source %q is capped by %s", source, row.ID)
		}
		if got := decideOne(f, PerUser, TierDefault); got != Block {
			t.Errorf("source %q = %s, want block", source, got)
		}
	}
}
