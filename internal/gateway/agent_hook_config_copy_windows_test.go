// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import "testing"

// TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite: on a Windows
// host, Copy-Item or Move-Item onto an agent hook config, with the home
// spelled as Windows spells it (C:\Users\alice) and backslash paths, is
// judged at least as the Set-Content of the same file, in every tier, on
// /inspect/tool, the Claude Code PowerShell tool and the Cursor and Kiro
// shell tools.
func TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite(t *testing.T) {
	fx12WindowsHost(t)
	routes := []fx12Route{fx12ClaudePowerShell}
	for _, r := range fx12ShellRoutes() {
		if r.conn == "cursor" || r.conn == "kiro" {
			routes = append(routes, r)
		}
	}
	agentHookConfigCopyParity(t, `C:\Users\alice`, `\`, true, routes)
}
