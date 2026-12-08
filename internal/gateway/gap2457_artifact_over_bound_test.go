// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-2457: a script a tool call runs whose analysis stops at a
// bound of its own (here more operands than the analysis reads) was an allow
// when the artifact check read and judged it within the hook call, and an
// alert (ACTION-ARTIFACT-UNREAD) when the hook budget ended first. The same
// call so got a verdict that followed the load of the machine: the Kiro and
// Claude Code routes of one parity row answered allow and alert in one race
// run. Such a script is judged only in part, so it now gets the answer of a
// script not judged to the end however fast it was read: an alert in the
// default and permissive tiers, the evaluation-limit block in the strict
// tier. A script below the bound keeps its own verdict.

func gap2457OverBoundBody(last string) string {
	words := make([]string, 0, 256)
	for i := range 255 {
		words = append(words, fmt.Sprintf("r109g%d", i))
	}
	return "#!/bin/sh\ncp " + strings.Join(words, " ") + " " + last + "\n"
}

func TestGAP2457OverBoundScriptAnswerFollowsNoClock(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2457-artifact-over-bound"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	credential := gap2171Script(t, "prog.sh", gap2457OverBoundBody("/Users/alice/.netrc"))
	benignLong := gap2171Script(t, "copy.sh", gap2457OverBoundBody("backup/"))
	benignShort := gap2171Script(t, "build.sh", gap2171Benign)

	body := gap2457OverBoundBody("backup/")
	if got := actionfacts.Analyze(actionfacts.Input{Tool: "shell", Command: body, CWD: t.TempDir()}).Parse.Status; got != actionfacts.StatusLimitExceeded {
		t.Fatalf("fixture no longer passes the analysis bound: status %q", got)
	}

	unreadAlert := func(t *testing.T, name string, findings []RuleFinding, reason string) {
		t.Helper()
		unread := findingWithID(findings, artifactUnreadRuleID)
		if unread == nil {
			t.Fatalf("%s: over-bound script judged as complete: %v", name, FindingStrings(findings))
		}
		if unread.Evidence != reason {
			t.Fatalf("%s: evidence %q, want %q", name, unread.Evidence, reason)
		}
		if unread.contributesToEnforcement() || !unread.contributesToAlertOnly() {
			t.Fatalf("%s: over-bound script must alert, never block, outside strict: %+v", name, *unread)
		}
	}

	t.Run("read in time: reported judged in part", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			facts actionfacts.Facts
		}{{"credential operand", credential}, {"benign twin past the bound", benignLong}} {
			unreadAlert(t, tc.name, promotedArtifactFindings(t.Context(), req, tc.facts, true, nil), artifactOverBoundReason)
		}
		if got := promotedArtifactFindings(t.Context(), req, benignShort, true, nil); len(got) != 0 {
			t.Fatalf("benign twin below the bound: %v", FindingStrings(got))
		}
	})

	t.Run("budget ended: the same answer", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		unreadAlert(t, "credential operand", promotedArtifactFindings(ctx, req, credential, true, nil), artifactUnreadReason)
	})

	t.Run("strict tier: evaluation-limit block", func(t *testing.T) {
		ctx := withShareBodyStrict(t.Context(), func() bool { return true })
		findings := promotedArtifactFindings(ctx, req, credential, true, nil)
		limit := findingWithID(findings, "ACTION-COMPOUND-LIMIT")
		if limit == nil || !limit.contributesToEnforcement() || limit.Evidence != artifactOverBoundReason {
			t.Fatalf("strict over-bound script: %v", FindingStrings(findings))
		}
		if findingWithID(findings, artifactUnreadRuleID) != nil {
			t.Fatalf("strict over-bound script carries the alert as well: %v", FindingStrings(findings))
		}
	})
}
