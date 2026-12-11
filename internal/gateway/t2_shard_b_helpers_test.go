// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "github.com/defenseclaw/defenseclaw/internal/guardrail/decide"

func guardrailActionForFindings(findings []RuleFinding, actionFor func(severity string) string) string {
	return decideAction(decide.Decide(decide.Input{
		Findings: decideFindings(findings), Surface: decide.SurfaceContent, Levels: levelsFromActionFor(actionFor),
	}).Action)
}
