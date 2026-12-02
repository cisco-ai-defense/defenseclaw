// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// On a Windows hook host the shell an MCP or other generic tool runs its
// command text in is a Windows one (cmd.exe for a Node or Python spawn with
// a shell, PowerShell for a PowerShell server), but the reader reads a
// generic tool's command text as POSIX, where a backslash is an escape:
// {"command": "cp a.txt C:\\Users\\me\\.ssh\\authorized_keys"} named no
// keys file and was allowed, where the Bash and PowerShell tools block the
// same text (rel-1-0-10:GAP-2533). The call is also judged as its text in
// the Windows dialect that runs it (CMD for one whole cmd /c call,
// PowerShell otherwise), and that reading only adds findings, as the other
// Windows readings of a call do. The call's own reading stays as it was.

// genericTextWindowsTwinRequest is that Windows reading of a generic tool's
// call whose arguments give a command text, on a Windows hook host.
func genericTextWindowsTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	input := request.Input
	if !request.windowsDialectReadings || request.readingTwin || request.argvTextTwin ||
		input.DialectHint != "" || actionfacts.KnownTool(input.Tool) {
		return trustedActionRequest{}, false
	}
	text, ok := paramsCommandText(input)
	if !ok {
		if text, ok = actionfacts.ArgumentCommand(input); !ok {
			return trustedActionRequest{}, false
		}
	}
	raw, err := json.Marshal(map[string]string{"command": text})
	if err != nil {
		return trustedActionRequest{}, false
	}
	twin := windowsReadingTwin(request)
	twin.Input.Args = raw
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	if soleCMDInvocation(text) {
		twin.Input.DialectHint = actionfacts.DialectCMD
	}
	twin.LegacyText = string(raw)
	twin.conflictSource = nil
	return twin, true
}
