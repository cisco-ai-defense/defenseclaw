// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// On a Windows hook host the shell an MCP or other generic tool runs its
// command text in is a Windows one (cmd.exe for a Node or Python spawn with
// a shell, PowerShell for a PowerShell server), but the reader reads a
// generic tool's command text as POSIX, where a backslash is an escape:
// {"command": "cp a.txt C:\\Users\\me\\.ssh\\authorized_keys"} named no
// keys file and was allowed, where the Bash and PowerShell tools block the
// same text (rel-1-0-10:GAP-2533). The call is also judged as the same text
// sent to the PowerShell tool, with every Windows reading that tool's call
// gets (a cmd /c body is read in CMD there), and that reading only adds
// findings, as the other Windows readings of a call do. The call's own
// reading stays as it was.
//
// A code body ({"code": TEXT} on a code runner: Playwright, Jupyter) is a
// program in the tool's own language, which no shell of the host reads, so it
// has no such twin: JavaScript read as PowerShell statements passed the
// compound limit and blocked in strict (rel-1-0-10:GAP-2640). For the same
// reason the twin adds only what it proves: the limits of reading a text as
// PowerShell (its own ACTION-PARSE-FAILURE and ACTION-COMPOUND-LIMIT) are not
// the call's, unless they are the floor of a DefenseClaw state write the
// reading proves (partialStateWriteFloor), as for the argv text twin.

// genericTextWindowsTool is the shell tool the twin is sent to.
const genericTextWindowsTool = "PowerShell"

// genericTextWindowsTwinRequest is that PowerShell-tool reading of a generic
// tool's call whose arguments give a command text or a word list, on a
// Windows hook host.
// Its tool has an argument contract, so it is not twinned again.
func genericTextWindowsTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	return genericTextWindowsTwinRequestView(request, false)
}

func genericTextWindowsTwinRequestView(request trustedActionRequest, paramsView bool) (trustedActionRequest, bool) {
	input := request.Input
	if !request.windowsDialectReadings || request.readingTwin || request.argvTextTwin ||
		input.DialectHint != "" || actionfacts.KnownTool(input.Tool) {
		return trustedActionRequest{}, false
	}
	if paramsView {
		inner, ok := paramsEnvelopeArgs(input.Args)
		if !ok {
			return trustedActionRequest{}, false
		}
		input.Args = inner
	}
	if actionfacts.ArgumentCodeBody(input) {
		return trustedActionRequest{}, false
	}
	text, ok := actionfacts.ArgumentCommand(input)
	if !ok && paramsView {
		text, ok = paramsCommandText(request.Input)
	}
	if !ok {
		// A word list is sent as its text, each word quoted as it was.
		if text, _, ok = argumentArgvText(input, false); !ok {
			return trustedActionRequest{}, false
		}
	}
	raw, err := json.Marshal(map[string]string{"command": text})
	if err != nil {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Tool = genericTextWindowsTool
	twin.Input.Args, twin.Input.Argv, twin.Input.Command = raw, nil, ""
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	twin.windowsPowerShellReading = nil
	twin.LegacyText = string(raw)
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

// genericTextWindowsTwinProven is the findings of that PowerShell reading the
// call takes: its own unknown tier is left out, but for the floor of a
// DefenseClaw state write the reading proves.
func genericTextWindowsTwinProven(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(findings, func(finding RuleFinding) bool {
		switch trustedActionFindingKey(finding.RuleID) {
		case trustedActionFindingKey(evaluationLimitRuleID):
			return !partialStateWriteFloor(finding)
		case trustedActionFindingKey(parseFailureRuleID):
			return true
		}
		return false
	})
}
