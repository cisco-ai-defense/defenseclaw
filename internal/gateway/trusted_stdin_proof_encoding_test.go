// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestStdinProgramProofNeedsStableNativeSource(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tool            string
		connector       string
		dialect         actionfacts.Dialect
		windowsShell    bool
		codexPowerShell bool
		wantProved      bool
	}{
		{name: "PowerShell tool", tool: "PowerShell"},
		{name: "pwsh tool", tool: "pwsh"},
		{name: "PowerShell dialect", tool: "Bash", dialect: actionfacts.DialectPowerShell},
		{name: "Windows shell dialect", tool: "Bash", windowsShell: true},
		{name: "Codex Windows shell", tool: "Bash", connector: "codex", dialect: actionfacts.DialectPOSIX, codexPowerShell: true},
		{name: "POSIX Bash", tool: "Bash", dialect: actionfacts.DialectPOSIX, wantProved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previousCodexShell := codexShellRunsPowerShell
			codexShellRunsPowerShell = tc.codexPowerShell
			t.Cleanup(func() { codexShellRunsPowerShell = previousCodexShell })
			request := trustedActionRequest{}
			request.Connector = tc.connector
			request.Input.Tool = tc.tool
			request.Input.Command = "echo 'git status' | bash"
			request.Input.DialectHint = tc.dialect
			request.windowsShellDialect = tc.windowsShell
			proof := &trustedStdinProgramProof{tool: tc.tool, command: request.Input.Command}
			request.stdinProgramProof = proof
			proof.markComplete(request)
			if got := proof.proves(request); got != tc.wantProved {
				t.Errorf("source proved = %t, want %t", got, tc.wantProved)
			}
		})
	}
}
