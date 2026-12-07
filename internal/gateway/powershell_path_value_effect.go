// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// powerShellPathValueEffectRequest is the effects lane reading of a
// PowerShell call with every argument whose path PowerShell computes from
// known parts written out as a literal (actionfacts.PowerShellPathValueText).
// The readers judge that spelling as a reading twin
// (powerShellPathValueTwinRequest), but the effects lane runs once, on the
// call as sent, and it is the reading that proves a write in a function body
// or a pipeline callback block. So function F { Set-Content -Path (Join-Path
// $HOME x) -Value y }; F, or the same body set with Set-Item Function:F and
// called from ForEach-Object, was allowed with no finding while its literal
// spelling was proven (rel-1-0-10:GAP-2448, rel-1-0-6:GAP-0456). The reading
// records nothing and changes no session state: it is one more spelling of
// the call, not a call the agent ran.
func powerShellPathValueEffectRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	command, known := trustedBashCommandInput(request.Input)
	if !known || !powerShellPathValueEffectDialect(request, command) {
		return trustedActionRequest{}, false
	}
	text, changed := actionfacts.PowerShellPathValueText(command)
	if !changed {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Args, twin.Input.Argv = nil, nil
	twin.Input.Command, twin.LegacyText = text, text
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	twin.windowsPowerShellReading = nil
	twin.recordEffectShadow = nil
	twin.aliasPending, twin.aliasTwin = nil, true
	return twin, true
}

// powerShellPathValueEffectDialect reports a call the lane reads before its
// dialect is known that runs as PowerShell: a PowerShell hint or the Windows
// selection PowerShell reading, a tool that names PowerShell (the rule the
// analysis itself applies, actionfacts.RawCommandDialect), or the Codex shell
// tool where Codex runs it in PowerShell (codexShellRunsPowerShell).
func powerShellPathValueEffectDialect(request trustedActionRequest, command string) bool {
	if request.Input.DialectHint == actionfacts.DialectPowerShell || request.windowsPowerShellReading != nil {
		return true
	}
	if request.Input.DialectHint != "" && request.Input.DialectHint != actionfacts.DialectNone {
		return false
	}
	if actionfacts.RawCommandDialect(request.Input.Tool, "", command) == actionfacts.DialectPowerShell {
		return true
	}
	return request.Connector == "codex" && codexShellRunsPowerShell && codexShellExecutionTool(request.Input.Tool)
}

// withPowerShellPathValueEffects adds to the effect findings of the call the
// findings of its written-out reading that a known effect proves and that
// the call does not already have: a raise only. A finding of that reading
// that rests on an unknown, or that only records, is not taken, so the
// spelling adds no unknown tier.
func withPowerShellPathValueEffects(own, twin []RuleFinding) []RuleFinding {
	for _, f := range twin {
		if f.Proof.Source != decide.SourceEffects || f.Proof.Kind == decide.KindUnspecified ||
			f.Proof.Certainty != decide.CertKnown || !f.contributesToEnforcement() {
			continue
		}
		held := false
		for _, o := range own {
			if o.RuleID == f.RuleID && o.profile == f.profile {
				held = true
				break
			}
		}
		if !held {
			own = append(own, f)
		}
	}
	return own
}
