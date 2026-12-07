// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package psparse

import (
	"strings"
	"testing"
)

func TestEvaluatedHashtableValueCommandsKeepsDataInert(t *testing.T) {
	for _, row := range []struct {
		name, source string
		complete     bool
		listed       bool
	}{
		{"evaluated value", `@{ a = $(& C:\tools\mimikatz.exe) }`, true, true},
		{"assigned evaluated value", `$h = @{ a = $(& C:\tools\mimikatz.exe) }`, true, true},
		{"bare value call", `@{ a = & C:\tools\mimikatz.exe }`, true, true},
		{"literal table", `$h = @{ mimikatz = 1; rubeus = 2 }`, true, false},
		{"stored block", `$h = @{ a = { & C:\tools\mimikatz.exe } }`, true, false},
		{"here string", "$h = @{ t = $(Get-Date) }; $s = @'\n& C:\\tools\\mimikatz.exe\n'@", true, false},
		{"single quoted line", "$h = @{ t = $(Get-Date) }; $s = '\n& C:\\tools\\mimikatz.exe\n'", true, false},
		{"double quoted line", "$h = @{ t = $(Get-Date) }; $s = \"\n& C:\\tools\\mimikatz.exe\n\"", true, false},
		{"block comment", "$h = @{ t = $(Get-Date) }; <#\n& C:\\tools\\mimikatz.exe\n#>", true, false},
		{"here string inside value", "@{ a = $(Write-Output @'\n& C:\\tools\\mimikatz.exe\n'@) }", true, false},
		{"unbalanced table", `@{ a = $(& C:\tools\mimikatz.exe)`, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			commands, complete, cut := EvaluatedHashtableValueCommands(row.source)
			if complete != row.complete || cut.Any() {
				t.Fatalf("complete=%t cut=%v, want complete=%t no cut", complete, cut, row.complete)
			}
			listed := false
			for _, command := range commands {
				listed = listed || strings.HasPrefix(strings.TrimSpace(command), `& C:\tools\mimikatz.exe`)
			}
			if listed != row.listed {
				t.Errorf("listed command in evaluated values=%t, want %t", listed, row.listed)
			}
		})
	}
}
