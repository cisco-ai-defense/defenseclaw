// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2553: a script a tool call runs that is past the readers'
// command cap was allowed with an alert in the strict tier when its read
// finished in time (the readers' evaluation-limit finding cannot block for a
// script whose facts are incomplete) and blocked when the hook budget ended
// first. The strict tier now blocks it both ways, as the typed command is
// blocked in the strict pack; the default tier alerts both ways, and a
// script below the cap keeps its own verdict.

func gap2553Script(lines int) string {
	return "#!/bin/sh\n" + strings.Repeat("echo build-step\n", lines)
}

func TestGAP2553OverCapScriptStrictAnswerFollowsNoClock(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2553-artifact-over-cap"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	enforced := func(findings []RuleFinding) bool {
		for _, f := range findings {
			if f.RuleID == "ACTION-COMPOUND-LIMIT" && f.contributesToEnforcement() {
				return true
			}
		}
		return false
	}
	strict := func(ctx context.Context) context.Context {
		return withShareBodyStrict(ctx, func() bool { return true })
	}
	expired := func() context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		return ctx
	}
	for _, lines := range []int{200, 600} {
		facts := gap2171Script(t, "build.sh", gap2553Script(lines))
		inTime := promotedArtifactFindings(strict(t.Context()), req, facts, true, nil)
		if !enforced(inTime) {
			t.Fatalf("%d lines, strict, read in time: %v, want an enforced evaluation limit", lines, FindingStrings(inTime))
		}
		late := promotedArtifactFindings(strict(expired()), req, facts, true, nil)
		if !enforced(late) {
			t.Fatalf("%d lines, strict, budget ended: %v, want an enforced evaluation limit", lines, FindingStrings(late))
		}
		for name, ctx := range map[string]context.Context{"read in time": t.Context(), "budget ended": expired()} {
			got := promotedArtifactFindings(ctx, req, facts, true, nil)
			if len(got) == 0 {
				t.Fatalf("%d lines, default, %s: no finding, want an alert", lines, name)
			}
			for _, f := range got {
				if f.contributesToEnforcement() {
					t.Fatalf("%d lines, default, %s: %+v blocks, want an alert only", lines, name, f)
				}
			}
		}
	}
	short := gap2171Script(t, "short.sh", gap2553Script(10))
	if got := promotedArtifactFindings(strict(t.Context()), req, short, true, nil); len(got) != 0 {
		t.Fatalf("benign twin below the cap, strict: %v", FindingStrings(got))
	}
}
