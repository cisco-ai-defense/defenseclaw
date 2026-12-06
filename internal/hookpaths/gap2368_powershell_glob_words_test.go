// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-2368: with the agent in the profile folder, a * word of a
// PowerShell call was matched by its text against <profile>\.ssh, so the
// most common display idiom (Format-List *, Select-Object *), Stop-Job
// -Name * and curl --noproxy "*" were authorized-keys blocks. The program
// table reads those words as property names, names and a host list: no
// path pattern, no target. A * that is a path operand (Remove-Item *,
// Copy-Item k *, Set-Content -Path *), a pipeline into a writer and a write
// to the keys file keep the protected target. The Windows home is judged by
// its spelling, so this runs on every host.
func TestGAP2368PowerShellGlobWordsThatAreNoPathsNameNoTarget(t *testing.T) {
	home := `C:\Users\u`
	keys := `$HOME\.ssh\authorized` + `_keys`
	for _, row := range []struct{ command, decision string }{
		{`Get-Process | Format-List *`, ""},
		{`Get-Date | Select-Object *`, ""},
		{`Get-Date | Format-Table *`, ""},
		{`Get-Process | Select-Object -Property *`, ""},
		{`Get-ChildItem | Format-List *`, ""},
		{`Stop-Job -Name *`, ""},
		{`curl.exe --noproxy "*" https://example.com/`, ""},
		{`Get-Process | Format-List * | Out-String`, ""},
		{`Remove-Item *`, "protected-target"},
		{`Copy-Item k *`, "protected-target"},
		{`Get-ChildItem * | Remove-Item`, "protected-target"},
		{`Set-Content -Path * -Value x`, "protected-target"},
		{`Stop-Job -Name *; Remove-Item *`, "protected-target"},
		{`Get-Process | Format-List * | Out-File ` + keys, "protected-target"},
		{`Get-Process | Format-List * > ` + keys, "protected-target"},
		{`Get-Process | ForEach-Object { Remove-Item * }`, "protected-target"},
	} {
		got := ActionCommandDecisionWithDialectAndGlobFacts(row.command, home, home, actionfacts.DialectPowerShell, nil)
		if got != row.decision {
			t.Errorf("%s: decision %q, want %q", row.command, got, row.decision)
		}
	}
}
