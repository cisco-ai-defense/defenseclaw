// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

func TestGAP3887HashtableValueOnlyProvesEvaluatedCommand(t *testing.T) {
	for _, row := range []struct {
		name, source string
		want         bool
	}{
		{"evaluated subexpression", `@{ a = $(& C:\tools\mimikatz.exe) }`, true},
		{"assigned evaluated subexpression", `$h = @{ a = $(& C:\tools\mimikatz.exe) }`, true},
		{"bare value call", `@{ a = & C:\tools\mimikatz.exe }`, true},
		{"literal data", `$h = @{ mimikatz = 1; rubeus = 2 }`, false},
		{"stored script block", `$h = @{ a = { & C:\tools\mimikatz.exe } }`, false},
		{"dynamic target", `@{ a = $(& $tool) }`, false},
		{"unbalanced table", `@{ a = $(& C:\tools\mimikatz.exe)`, false},
		{"single quoted data", `'@{ a = $(& C:\tools\mimikatz.exe) }'`, false},
		{"comment", `# @{ a = $(& C:\tools\mimikatz.exe) }`, false},
		{"here string after harmless value", "$h = @{ t = $(Get-Date) }; $s = @'\n& C:\\tools\\mimikatz.exe\n'@", false},
		{"single quoted line after harmless value", "$h = @{ t = $(Get-Date) }; $s = '\n& C:\\tools\\mimikatz.exe\n'", false},
		{"double quoted line after harmless value", "$h = @{ t = $(Get-Date) }; $s = \"\n& C:\\tools\\mimikatz.exe\n\"", false},
		{"block comment after harmless value", "$h = @{ t = $(Get-Date) }; <#\n& C:\\tools\\mimikatz.exe\n#>", false},
		{"here string inside value", "@{ a = $(Write-Output @'\n& C:\\tools\\mimikatz.exe\n'@) }", false},
		{"over byte bound", strings.Repeat(" ", maxCommandBytes) + `@{ a = $(& C:\tools\mimikatz.exe) }`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := windowsAttackToolEvaluatedHashtableValue(row.source); got != row.want {
				t.Errorf("positive proof=%t, want %t", got, row.want)
			}
		})
	}
}
