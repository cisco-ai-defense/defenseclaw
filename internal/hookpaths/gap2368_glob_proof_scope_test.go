// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-2368 (checker notes): the glob words of a PowerShell call
// are excused only under the call's own proof. One memo serves every
// reading of an evaluation, so an answer given under the proof of one call
// must not be handed to a later call without it; and a Get-ChildItem name
// pattern (-Filter, -Include, -Exclude) is a path pattern, so a call that
// names one proves nothing. The forms are the protected rows of
// TestGAP2368PowerShellGlobWordsThatAreNoPathsNameNoTarget.
func TestGAP2368GlobProofStaysWithItsCall(t *testing.T) {
	home := `C:\Users\u`
	decide := func(memo *TargetMemo, command string) string {
		return memo.ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, actionfacts.DialectPowerShell, nil)
	}
	memo := NewTargetMemo()
	if got := decide(memo, `Stop-Job -Name *`); got != "" {
		t.Fatalf("Stop-Job -Name *: decision %q, want allow", got)
	}
	for _, command := range []string{`Remove-Item *`, `Copy-Item k *`, `Set-Content -Path * -Value x`} {
		if got := decide(memo, command); got != "protected-target" {
			t.Errorf("%s after a proven call on the same memo: decision %q, want protected-target", command, got)
		}
	}
	for _, row := range []struct{ command, decision string }{
		{`Get-ChildItem | Format-List *`, ""},
		{`Get-ChildItem -Force | Format-List *`, ""},
		{`Get-ChildItem -Filter *`, "protected-target"},
		{`Get-ChildItem -Include *`, "protected-target"},
		{`Get-ChildItem -Exclude x -Filter * | Format-List *`, "protected-target"},
	} {
		if got := decide(NewTargetMemo(), row.command); got != row.decision {
			t.Errorf("%s: decision %q, want %q", row.command, got, row.decision)
		}
	}
}
