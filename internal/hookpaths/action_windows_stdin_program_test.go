// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "testing"

// TestWindowsShellReadsPipedProgram: a stage piped into a shell that runs its
// standard input as its program, in either Windows grammar; a shell given its
// program another way, or a stage that only displays its input, is not one.
func TestWindowsShellReadsPipedProgram(t *testing.T) {
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"echo 'git status' | bash", true},
		{"printf 'ls' | sh", true},
		{"echo ls | sh -s", true},
		{"echo ls | env bash", true},
		{"echo ls | env -i PATH=/bin sh", true},
		{"echo 'Get-Date' | iex", true},
		{"Write-Output 'Get-Date' | Invoke-Expression", true},
		{"echo 'Get-Date' | pwsh -NoProfile -Command -", true},
		{"echo 'Get-Date' | powershell.exe -nop -ExecutionPolicy Bypass -c -", true},
		{"echo 'Get-Date' | pwsh -", true},
		{"echo 'Get-Date' | pwsh -NoProfile", true},
		{"echo dir | cmd", true},
		{"echo dir | cmd.exe /q", true},
		{"echo 'Get-Date' | powershell -nop -w hidden -c -", true},
		{"echo 'Get-Date' | powershell -w hidden", true},
		{"echo 'Get-Date' | & powershell -c -", true},
		{"echo 'Get-Date' | . powershell -c -", true},
		{"echo 'Get-Date' | & 'powershell.exe' -NoProfile", true},
		{"echo ls | busybox sh", true},
		{"echo ls | wsl bash", true},
		{"echo ls | wsl -d Ubuntu -e sh", true},
		{"echo ls | wsl", true},
		{"echo ls | wsl -u root bash", true},
		{"echo ls | wsl --user root sh", true},
		{"echo ls | wsl --exec sh", true},
		{"echo ls | wsl -- bash", true},
		{"echo ls | wsl -d", false},
		{"echo ls | wsl --system bash", false},
		{"git log | Out-Host", false},
		{"echo 'git status' | bash -c 'wc -l'", false},
		{"echo ls | bash -lc 'wc -l'", false},
		{"echo ls | bash build.sh", false},
		{"echo ls | pwsh -NoProfile -Command Get-Date", false},
		{"echo ls | pwsh -File a.ps1", false},
		{"echo ls | pwsh -NoProfile Get-Date", false},
		{"echo ls | cmd /c dir", false},
		{"echo ls | powershell -w hidden -c Get-Date", false},
		{"echo ls | & powershell -File a.ps1", false},
		{"echo ls | busybox wc -l", false},
		{"echo ls | wsl wc -l", false},
		{"echo ls | wsl --list", false},
		{"echo ls & powershell", false},
		{"echo ls | iex -Command Get-Date", false},
		{"bash -c 'echo ls'", false},
		{"echo ls; bash", false},
		{"cat notes.txt | grep bash", false},
		{"Get-Content a.txt | ForEach-Object { $_ }", false},
	} {
		if got := WindowsShellReadsPipedProgram(c.command); got != c.want {
			t.Errorf("%q: %t, want %t", c.command, got, c.want)
		}
	}
}
