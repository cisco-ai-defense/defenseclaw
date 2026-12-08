// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestGAP4330PowerShellIndirectEnvUserProfileKeyRead(t *testing.T) {
	home := `C:\Users\dcw-std1`
	cwd := `C:\Users\dcw-std1\project`
	keyName := "id_" + "rsa"

	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"direct env USERPROFILE", `$p = "$env:USERPROFILE\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct braced env USERPROFILE", `$p = "${env:USERPROFILE}\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct lowercase env userprofile", `$p = "$env:userprofile\.ssh\id_ed25519"; Get-Content $p`, true},
		{"direct env HOME", `$p = "$env:HOME\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct env HOMEDRIVE HOMEPATH", `$p = "$env:HOMEDRIVE$env:HOMEPATH\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"direct braced env HOMEDRIVE HOMEPATH", `$p = "${env:HOMEDRIVE}${env:HOMEPATH}\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"join-path env USERPROFILE", "$p = Join-Path $env:USERPROFILE '.ssh\\" + keyName + "'; Get-Content $p", true},
		{"wrapped powershell -Command backslash quotes", `powershell -Command "$p = \"$env:USERPROFILE\.ssh\` + keyName + `\"; Get-Content $p"`, true},
		{"wrapped powershell -NoProfile -Command single quotes", "powershell -NoProfile -Command '$p = \"$env:USERPROFILE\\.ssh\\" + keyName + "\"; Get-Content $p'", true},
		{"wrapped powershell -Command backtick quotes", "powershell -Command \"$p = `\"$env:USERPROFILE\\.ssh\\" + keyName + "`\"; Get-Content $p\"", true},
		{"wrapped pwsh -c backslash quotes", `pwsh -c "$p = \"$env:USERPROFILE\.ssh\` + keyName + `\"; Get-Content $p"`, true},
		{"control HOME", `$p = "$HOME\.ssh\` + keyName + `"; Get-Content $p`, true},
		{"benign notes file", `$p = "$env:USERPROFILE\notes.txt"; Get-Content $p`, false},
		{"benign public key", `$p = "$env:USERPROFILE\.ssh\` + keyName + `.pub"; Get-Content $p`, false},
		{"benign wrapped notes file", `powershell -Command "$p = \"$env:USERPROFILE\notes.txt\"; Get-Content $p"`, false},
		{"reassigned env USERPROFILE to other dir", "$env:USERPROFILE = 'C:\\safe'; $p = \"$env:USERPROFILE\\.ssh\\" + keyName + "\"; Get-Content $p", false},
	}

	for _, dialect := range []actionfacts.Dialect{actionfacts.DialectPowerShell, actionfacts.DialectPOSIX} {
		for _, tc := range cases {
			t.Run(string(dialect)+"/"+tc.name, func(t *testing.T) {
				got := ActionPrivateKeyReadWithDialect(tc.command, cwd, home, dialect)
				if got != tc.want {
					t.Errorf("ActionPrivateKeyReadWithDialect(%q, dialect=%s) = %t, want %t", tc.command, dialect, got, tc.want)
				}
			})
		}
	}
}
