// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "github.com/defenseclaw/defenseclaw/internal/actionfacts"

// powerShellPathValueTwinRequest is a PowerShell call read once more with
// every argument whose path PowerShell computes from known parts written out
// as a literal (actionfacts.PowerShellPathValueText): Set-Content -Path
// (Join-Path $HOME x), a $p bound to Join-Path or Get-Item, $p.FullName. The
// reader read such an argument as words split at blanks, so the write was to
// an unknown file (rel-1-0-10:GAP-2437, GAP-2448, rel-1-0-6:GAP-0462). It is
// a reading twin: it records nothing, makes no further readings, and only
// what it proves by a rule is kept (withTwinRuleProofs), so the call is never
// weaker than its reading as sent and gains no unknown tier from the twin.
func powerShellPathValueTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, bool) {
	if request.readingTwin || request.simpleCommandPass ||
		request.Input.DialectHint != actionfacts.DialectPowerShell && facts.Parse.Dialect != actionfacts.DialectPowerShell {
		return trustedActionRequest{}, false
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return trustedActionRequest{}, false
	}
	text, changed := actionfacts.PowerShellPathValueText(command)
	if !changed {
		return trustedActionRequest{}, false
	}
	twin := windowsReadingTwin(request)
	twin.Input.Args, twin.Input.Argv = nil, nil
	twin.Input.Command, twin.LegacyText = text, text
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	twin.windowsPowerShellReading = nil
	twin.posixReadingTwin, twin.grammarPlacementTwin = false, false
	return twin, true
}
