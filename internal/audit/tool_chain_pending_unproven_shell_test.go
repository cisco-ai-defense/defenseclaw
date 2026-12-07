// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// unprovenShellResolve prepares a proposal that starts the download-then-run
// chain (alert-only) and the secret-read chain (block-eligible in strict),
// resolves it with outcome and the unproven-shell mark, and reports what a
// later run step and a later egress step then raise.
func unprovenShellResolve(
	t *testing.T,
	outcome ToolChainPendingOutcome,
	unproven bool,
) (download, downloadDenied, secretRead, secretDenied bool) {
	t.Helper()
	fixture := newToolChainFixture(t, ":memory:")
	dl, secret := guardrail.ToolChainDownloadThenExecuteSameArtifact, guardrail.ToolChainSecretReadThenEgress
	pre := fixture.seed(t, "unproven", correlationDigest("unproven-pre"))
	prepare := ToolChainPreparePendingInput{
		ConnectorInstanceID:  pre.ConnectorInstanceID,
		ToolInvocationDigest: correlationDigest("unproven-invocation"),
		PreSemanticEventID:   pre.SemanticEventID,
		PreInputFingerprint:  pre.InputFingerprint,
		RulesetFingerprint:   pre.RulesetFingerprint,
		Projection:           toolChainProjection(t, []string{dl, secret}, 1, true),
	}
	if _, err := fixture.chain.PreparePending(t.Context(), prepare); err != nil {
		t.Fatal(err)
	}
	fixture.now = fixture.now.Add(time.Second)
	terminal := fixture.seed(t, "unproven", correlationDigest("unproven-terminal"))
	resolved, err := fixture.chain.ResolvePending(t.Context(), ToolChainResolvePendingInput{
		ConnectorInstanceID:      terminal.ConnectorInstanceID,
		ToolInvocationDigest:     prepare.ToolInvocationDigest,
		Outcome:                  outcome,
		RulesetFingerprint:       prepare.RulesetFingerprint,
		TerminalSemanticEventID:  terminal.SemanticEventID,
		TerminalInputFingerprint: terminal.InputFingerprint,
		UnprovenShellMayHaveRun:  unproven,
	})
	if err != nil || resolved.Status != ToolChainPendingResolved {
		t.Fatalf("resolve=%#v err=%v", resolved, err)
	}
	for _, id := range []string{dl, secret} {
		fixture.now = fixture.now.Add(time.Second)
		final := fixture.seed(t, "unproven", correlationDigest("unproven-final-"+id))
		final.Projection = toolChainProjection(t, []string{id}, 2, true)
		final.DenyEligible = true
		matched, err := fixture.chain.Observe(t.Context(), final)
		if err != nil {
			t.Fatal(err)
		}
		bit, _ := guardrail.ToolChainResultMask(id)
		if id == dl {
			download, downloadDenied = matched.DetectedMask&bit != 0, matched.DeniedMask&bit != 0
		} else {
			secretRead, secretDenied = matched.DetectedMask&bit != 0, matched.DeniedMask&bit != 0
		}
	}
	return download, downloadDenied, secretRead, secretDenied
}

// rel-1-0-6:GAP-0581: an unknown result of a Codex shell call promotes the
// earlier steps of the alert-only chains alone, with no enforcement step:
// the download-then-run chain joins its run as an alert, while the
// secret-read chain, which can block, still needs a proven success. A
// proven success promotes both (the control); an unknown result without
// the mark promotes neither, as before.
func TestToolChainUnprovenShellRunPromotesOnlyAlertOnlySteps(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		outcome                            ToolChainPendingOutcome
		unproven                           bool
		download, secretRead, secretBlocks bool
	}{
		{"unknown unproven shell run", ToolChainPendingOutcomeUnknown, true, true, false, false},
		{"unknown without the mark", ToolChainPendingOutcomeUnknown, false, false, false, false},
		{"proven success", ToolChainPendingOutcomeSuccess, false, true, true, true},
	} {
		download, downloadDenied, secretRead, secretDenied := unprovenShellResolve(t, tc.outcome, tc.unproven)
		if download != tc.download || downloadDenied {
			t.Errorf("%s: download chain detected=%v denied=%v, want detected=%v denied=false",
				tc.name, download, downloadDenied, tc.download)
		}
		if secretRead != tc.secretRead || secretDenied != tc.secretBlocks {
			t.Errorf("%s: secret-read chain detected=%v denied=%v, want detected=%v denied=%v",
				tc.name, secretRead, secretDenied, tc.secretRead, tc.secretBlocks)
		}
	}
}

// A success is proven, and a failure, denial or cancellation is proven not
// to be a run: only an unknown result may carry the mark.
func TestToolChainUnprovenShellRunNeedsAnUnknownOutcome(t *testing.T) {
	fixture := newToolChainFixture(t, ":memory:")
	seed := fixture.seed(t, "unproven-validate", correlationDigest("fp"))
	for _, outcome := range []ToolChainPendingOutcome{
		ToolChainPendingOutcomeSuccess, ToolChainPendingOutcomeFailure,
		ToolChainPendingOutcomeDenied, ToolChainPendingOutcomeCancelled,
	} {
		err := validateToolChainResolvePendingInput(ToolChainResolvePendingInput{
			ConnectorInstanceID:      seed.ConnectorInstanceID,
			ToolInvocationDigest:     correlationDigest("x"),
			Outcome:                  outcome,
			RulesetFingerprint:       seed.RulesetFingerprint,
			TerminalSemanticEventID:  seed.SemanticEventID,
			TerminalInputFingerprint: seed.InputFingerprint,
			UnprovenShellMayHaveRun:  true,
		})
		if err == nil {
			t.Errorf("%s with the mark was accepted", outcome)
		}
	}
}
