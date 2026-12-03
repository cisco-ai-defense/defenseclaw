// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "testing"

// TestWindowsPowerShellReadsPositionalCommand: Windows PowerShell given its
// command as a plain argument, directly, behind cmd /c or the call operator,
// in either Windows grammar; a command given by -Command, -File,
// -EncodedCommand or standard input, a lone script path (run as -File),
// pwsh, or a word that only names powershell, is not one.
func TestWindowsPowerShellReadsPositionalCommand(t *testing.T) {
	for _, c := range []struct {
		command string
		want    bool
	}{
		{`cmd /c Powershell.exe "Get-Date; Invoke-Thing -Payload x"`, true},
		{`Powershell.exe "Get-Date"`, true},
		{`powershell Get-Date`, true},
		{`powershell -NoProfile -ExecutionPolicy Bypass "Get-Date"`, true},
		{`powershell -nop -w hidden "Get-Date"`, true},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe "Get-Date"`, true},
		{`& powershell.exe "Get-Date"`, true},
		{`cmd.exe /k powershell "Get-Date"`, true},
		{`cmd /c "powershell Get-Date"`, true},
		{`Get-ChildItem; powershell "Get-Date"`, true},
		{`echo ok | powershell "Get-Date"`, true},
		{`. powershell "Get-Date"`, true},
		{`powershell ".\build.ps1; Get-Date"`, true},
		{`powershell .\build.ps1`, false},
		{`powershell -NoProfile -ExecutionPolicy Bypass .\scripts\setup.ps1`, false},
		{`powershell C:\tools\Setup.PS1 -Mode quick`, false},
		{`cmd /c powershell .\build.ps1`, false},
		{`cmd /r powershell "Get-Date"`, true},
		{`powershell /c "Get-Date"`, false},
		{`powershell /File a.ps1`, false},
		{`powershell -cwa "Get-Date"`, false},
		{`powershell -ep Bypass -File a.ps1`, false},
		{`powershell -ExecutionPolicy Bypass -c Get-Date`, false},
		{`powershell -w hidden -File a.ps1`, false},
		{`powershell -Version 5.1 -File a.ps1`, false},
		{`powershell -c "Get-Date"`, false},
		{`powershell -Command "Get-Date"`, false},
		{`cmd /c powershell.exe -Command "Get-Date"`, false},
		{`powershell -File a.ps1`, false},
		{`powershell -EncodedCommand ZABpAHIA`, false},
		{`powershell -ec ZABpAHIA`, false},
		{`powershell -NoProfile`, false},
		{`echo Get-Date | powershell -`, false},
		{`pwsh "Get-Date"`, false},
		{`pwsh build.ps1`, false},
		{`cmd /c dir`, false},
		{`Get-Content powershell.txt`, false},
		{`echo powershell Get-Date`, false},
		{`git log --grep powershell`, false},
	} {
		if got := WindowsPowerShellReadsPositionalCommand(c.command); got != c.want {
			t.Errorf("%q: %t, want %t", c.command, got, c.want)
		}
	}
}
