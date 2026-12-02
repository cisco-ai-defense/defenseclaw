// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A generic tool's spawn call (a program word beside its argument list,
// {"command": "head", "args": ["-n", "5", FILE]}, under file, program or
// executable too) is read as the one argv PROGRAM ARGS (rel-1-0-10:GAP-2440,
// GAP-2526). Before the join the program and the list were two sources of one
// command, and the call kept the legacy alert of a credential file named in
// its arguments; joined, a credential read takes the verdict of its text
// form, a record, so the call gave that alert back (rel-1-0-10:GAP-2646). The
// call is also judged read apart, as it was then (actionfacts.Input
// SpawnApart), and that reading only raises it: the call keeps the stronger
// answer of the two, rule by rule.

// spawnApartTwinRequest is the reading apart of a generic tool's call whose
// spawn program and list the reader joins (actionfacts.SpawnProgramJoined).
func spawnApartTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	input := request.Input
	if request.argvTextTwin || bytes.IndexByte(input.Args, '[') < 0 || !actionfacts.SpawnProgramJoined(input) {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.SpawnApart = true
	twin.guestMemo, twin.conflictSource = nil, nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

// withSpawnApartFindings returns findings with what the reading apart, apart,
// holds stronger: a finding it raises (withOverLimitTwinFindings), and an
// alert of a rule findings hold only as records. The alert takes the place of
// the record of its own rule, or joins the records of the other rules of its
// owner; a rule findings already hold past a record keeps its finding.
func withSpawnApartFindings(findings, apart []RuleFinding) []RuleFinding {
	findings = withOverLimitTwinFindings(findings, apart)
	for _, alert := range apart {
		if alert.Proof.Recorded() || alert.contributesToEnforcement() {
			continue
		}
		key := trustedActionFindingKey(alert.RuleID)
		held, record := false, -1
		for index, finding := range findings {
			if trustedActionFindingKey(finding.RuleID) != key {
				continue
			}
			if !finding.Proof.Recorded() {
				held = true
				break
			}
			if record < 0 && finding.RuleID == alert.RuleID {
				record = index
			}
		}
		switch {
		case held:
		case record >= 0:
			findings[record] = withFloorRaiseOnlyOf(alert, findings[record])
		case slices.ContainsFunc(findings, func(finding RuleFinding) bool {
			return trustedActionFindingKey(finding.RuleID) == key
		}):
			findings = append(findings, alert)
		}
	}
	return findings
}
