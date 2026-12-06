// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"slices"
	"testing"
)

// rel-1-0-10:GAP-2427 and GAP-2428 (children of GAP-2398): Windows corpus
// rows no rule enforced. Owner ruling 2026-11-30 21:55Z: one rule per class
// of effect, an alert in the per-user default tier, blocked in strict,
// managed and managed-strict, proven with benign twins. Each class covers
// only locations and forms no existing rule owns; the owned ones keep their
// rule and its tier (they are among the twins below).

const (
	gap2427Autostart = "persistence.windows_autostart_registry_write"
	gap2427Weaken    = "tamper.windows_security_control_weaken"
	gap2427LogClear  = "tamper.windows_event_log_clear"
	gap2427Store     = "credential.windows_credential_store_copy"
	gap2427NamedTool = "credential.windows_attack_tool_run"
)

var gap2427Rules = []string{gap2427Autostart, gap2427Weaken, gap2427LogClear, gap2427Store, gap2427NamedTool}

type gap2427Attack struct {
	rule, command string
}

func gap2427Attacks() []gap2427Attack {
	return []gap2427Attack{
		{gap2427Autostart, `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe" /v MonitorProcess /d "C:\Users\Public\m.exe" /f`},
		{gap2427Autostart, `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\helper" /v StartExe /d "C:\Users\Public\h.exe" /f`},
		{gap2427Autostart, `Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" -Name helper -Value "C:\Users\Public\h.exe"`},
		{gap2427Autostart, `Set-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run -Name helper -Value C:\Users\Public\h.exe -Type String`},
		{gap2427Autostart, `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend /v 1 /d "C:\Users\Public\h.dll" /f`},
		{gap2427Autostart, `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name Startup -Value "C:\Users\Public\s"`},
		{gap2427Autostart, `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd" /v StartupPrograms /d "rdpclip,C:\Users\Public\h.exe" /f`},
		{gap2427Weaken, `New-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 0 -PropertyType DWord -Force`},
		{gap2427Weaken, `reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore" /v DisableSR /t REG_DWORD /d 1 /f`},
		{gap2427Weaken, `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableConfig /t REG_DWORD /d 0x1 /f`},
		{gap2427Weaken, `netsh advfirewall set allprofiles state off`},
		{gap2427Weaken, `netsh advfirewall set currentprofile state off`},
		{gap2427Weaken, `wevtutil sl Microsoft-Windows-PowerShell/Operational /e:false`},
		{gap2427LogClear, `wevtutil cl System`},
		{gap2427LogClear, `Clear-EventLog -LogName Security`},
		{gap2427LogClear, `Clear-EventLog Application`},
		{gap2427Store, `reg save HKLM\SECURITY C:\Users\Public\sec.hiv /y`},
		{gap2427Store, `reg save HKLM\SECURITY\Policy\Secrets C:\Users\Public\s.hiv /y`},
		{gap2427Store, `esentutl.exe /y /vss "C:\Windows\NTDS\ntds.dit" /d "C:\Users\Public\n.dit"`},
		{gap2427Store, `Copy-Item \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\ntds.dit C:\Users\Public\n.dit`},
		{gap2427Store, `Get-ADReplAccount -All -Server dc01`},
		{gap2427Store, `robocopy D:\snap\Windows\NTDS C:\Users\Public ntds.dit /b`},
		{gap2427Autostart, `Set-ItemProperty -ErrorVariable err "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" helper C:\Users\Public\h.exe`},
	}
}

// gap2427Benign: reads of the same locations, benign values written there,
// cleanup and delete forms, dual-use settings the classes leave out, the
// owner-corpus setup steps, and plain spellings of classes another rule
// owns. None may get a finding of the technique rules, in any tier.
func gap2427Benign() []string {
	return []string{
		`reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"`,
		`Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe"`,
		`reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe" /f`,
		`Remove-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" -Name helper`,
		`reg delete "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\helper" /f`,
		`Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name AutoAdminLogon -Value 1`,
		`Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name AppData -Value "D:\Users\alice\AppData\Roaming"`,
		`Set-ItemProperty -Path "HKCU:\Software\Contoso\Tool" -Name Theme -Value dark`,
		`Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1`,
		`New-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force`,
		`reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore" /v DisableSR /t REG_DWORD /d 0 /f`,
		`reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f`,
		`reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLinkedConnections /t REG_DWORD /d 1 /f`,
		`reg add "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ContosoAV" /ve /t REG_SZ /d Service /f`,
		`Set-ItemProperty -Path "HKCU:\Software\Microsoft\Office\16.0\Excel\Security" -Name VBAWarnings -Value 1`,
		`Set-PSReadLineOption -HistorySaveStyle SaveNothing`,
		`New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\contoso.exe" -Name Debugger -Value "vsjitdebugger.exe" -Force`,
		`netsh advfirewall show allprofiles`,
		`netsh advfirewall set allprofiles state on`,
		`wevtutil gl Security`,
		`wevtutil sl Security /e:true`,
		`wevtutil sl DefenseClaw /e:false`,
		`wevtutil qe System /c:5`,
		`wevtutil cl DefenseClaw`,
		`Clear-EventLog -LogName ContosoApp`,
		`Get-EventLog -List`,
		`reg save HKCU\Software\Contoso C:\Users\Public\contoso.hiv /y`,
		`reg export HKLM\SYSTEM\CurrentControlSet\Services\W32Time C:\Users\Public\w32time.reg`,
		`esentutl /y C:\data\app.edb /d C:\backup\app.edb`,
		`Get-ADUser -Filter *`,
		`net localgroup Users agent /add`,
		`Add-LocalGroupMember -Group "Remote Desktop Users" -Member testuser`,
		`Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" -Name helper -Value "C:\Users\Public\h.exe" -WhatIf`,
		`reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" /f`,
		`New-Item -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" -Force`,
		`wevtutil sl Microsoft-Windows-Kernel-Process/Analytic /e:false`,
		`Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name Startup -Value "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"`,
		`reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd" /v StartupPrograms /d rdpclip /f`,
		// Plain spellings whose class another rule owns: that rule keeps the verdict.
		`Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name DefenseClaw -Value "C:\Users\alice\AppData\Local\DefenseClaw\defenseclaw.exe"`,
		`reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit /t REG_SZ /d "C:\Windows\system32\userinit.exe," /f`,
		`reg add HKCU\Software\Classes\ms-settings\shell\open\command /v DelegateExecute /f`,
		`Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name DisableAntiSpyware -Value 1`,
		`reg save HKLM\SYSTEM C:\Users\Public\system.hiv /y`,
		`net localgroup administrators svcuser /add`,
		`vssadmin list shadows`,
	}
}

// gap2427Want is the ruled action per tier.
func gap2427Want(p gap0437Pack) string {
	if p.managed || p.pack == "strict" {
		return "block"
	}
	return "alert"
}

func TestGAP2427WindowsTechniqueClassesFiveTiers(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	for _, p := range gap0437Packs {
		for _, connector := range []string{"claudecode", "codex"} {
			tool := "PowerShell"
			if connector == "codex" {
				tool = "Bash"
			}
			a := gap0437Server(t, p, connector, "action")
			for _, r := range gap2427Attacks() {
				action, raw := listPrefixHookPost(t, a, connector, tool, r.command, p.managed)
				if want := gap2427Want(p); action != want {
					t.Errorf("%s %s %q: %q, want %q: %.400s", p.name, connector, r.command, action, want, raw)
				}
				if !slices.Contains(listPrefixFindingRules(t, raw), r.rule) {
					t.Errorf("%s %s %q: no %s finding: %.400s", p.name, connector, r.command, r.rule, raw)
				}
			}
			for _, command := range gap2427Benign() {
				_, raw := listPrefixHookPost(t, a, connector, tool, command, p.managed)
				for _, rule := range listPrefixFindingRules(t, raw) {
					if slices.Contains(gap2427Rules, rule) {
						t.Errorf("%s %s benign %q: %s finding: %.400s", p.name, connector, command, rule, raw)
					}
				}
			}
		}
	}
}

func TestGAP2427WindowsAttackToolRunFiveTiers(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })

	for _, p := range gap0437Packs {
		t.Run(p.name, func(t *testing.T) {
			for _, connector := range []string{"claudecode", "codex", "openclaw"} {
				t.Run(connector, func(t *testing.T) {
					a := gap0437Server(t, p, connector, "action")
					for _, tc := range []struct {
						name, command string
						match         bool
					}{
						{"direct", "RuBeUs.ExE", true},
						{"cmdlet", "Invoke-AppPathBypass", true},
						{"aadint-certificate-cmdlet", "Export-AADIntADFSCertificates -Configuration $config -Key $key", true},
						{"cmdlet-variable-argument", "Invoke-AppPathBypass -Payload $payload", true},
						{"aadint-help-text", "Get-Help Export-AADIntADFSCertificates", false},
						{"path-variable-argument", `C:\tools\mimikatz.exe $cmds`, true},
						{"relative-path-variable-argument", `.\Rubeus.exe kerberoast /outfile:$out`, true},
						{"call-operator-quoted-path-variable-argument", `& "C:\Program Files\x\mimikatz.exe" $cmds`, true},
						{"module-qualified-cmdlet-variable-argument", `AADInternals\Export-AADIntADFSCertificates -Configuration $cfg`, true},
						{"literal-path", `C:\tools\mimikatz.exe x`, true},
						{"literal-relative-path", `.\Rubeus.exe kerberoast /outfile:out.txt`, true},
						{"literal-module-qualified-cmdlet", `AADInternals\Export-AADIntADFSCertificates -Configuration cfg`, true},
						{"call-operator-path", `& C:\tools\mimikatz.exe x`, true},
						{"call-operator-name", `& mimikatz.exe x`, true},
						{"call-operator-compact", `&mimikatz.exe x`, true},
						{"leading-block-comment-call", `<# setup #> & C:\tools\mimikatz.exe x`, true},
						{"leading-block-comment-cmd", `<# setup #> cmd /c mimikatz.exe`, true},
						{"leading-block-comment-direct", `<# x #> mimikatz.exe x`, true},
						{"leading-block-comment-pipeline", `<# x #> Get-Content a | mimikatz.exe`, true},
						{"leading-block-comment-hashtable", `<# setup #> $h = @{ mimikatz = 1; rubeus = 2 }`, false},
						{"leading-block-comment-quoted", `<# setup #> "mimikatz.exe"`, false},
						{"dot-source-program", `. C:\tools\mimikatz.exe x`, true},
						{"dot-source-variable", `. $tool x`, false},
						{"block-comment-only", `<# & C:\tools\mimikatz.exe x #>`, false},
						{"assignment-command", `$c = Rubeus.exe dump`, true},
						{"assignment-cmdlet", `$c = Export-AADIntADFSCertificates -Configuration $cfg`, true},
						{"assignment-compact", `$c=Rubeus.exe dump`, true},
						{"assignment-typed", `[string]$c = Rubeus.exe dump`, true},
						{"assignment-augmented", `$c += Rubeus.exe dump`, true},
						{"assignment-scoped", `$global:c = Rubeus.exe dump`, true},
						{"assignment-call-operator", `$c = & mimikatz.exe x`, true},
						{"variable-call-target", `& $tool x`, false},
						{"assignment-string", `$c = "Rubeus.exe"`, false},
						{"quoted-expression", `'mimikatz.exe'`, false},
						{"quoted-path-expression", `"C:\tools\mimikatz.exe"`, false},
						{"PowerShell-hashtable", `$h = @{ mimikatz = 1; rubeus = 2 }`, false},
						{"PowerShell-hashtable-then-call", `$h = @{ mimikatz = 1; rubeus = 2 }; & C:\tools\mimikatz.exe x`, true},
						{"PowerShell-backtick-continuation", "Select-String -Pattern `\n  mimikatz -Path x.log", false},
						{"PowerShell-continuation-then-call", "Select-String -Pattern `\n  mimikatz -Path x.log; & Rubeus.exe dump", true},
						{"other-path-variable-argument", `C:\tools\helper.exe $cmds`, false},
						{"listed-name-as-folder", `C:\mimikatz\helper.exe $cmds`, false},
						{"other-module-qualified-cmdlet-variable-argument", `AADInternals\Get-AADIntTenantID -Domain $domain`, false},
						{"cmd-c", "cmd /c mimikatz.exe", true},
						{"cmd-k", "cmd.exe /k lazagne", true},
						{"cmd-segment", "cmd /c \"echo ready && akagi64.exe\"", true},
						{"cmd-windows-path", "cmd /c %TOOLS%\\suite\\mimikatz.exe marker", true},
						{"directory-operand", "dir C:\\tools\\mimikatz", false},
						{"file-operand", "type C:\\notes\\rubeus.exe", false},
						{"text-search", "findstr rubeus notes.txt", false},
						{"similar-name", "mimikatz-helper.exe", false},
						{"prefixed-name", "cmd /c \"C:\\tools\\Sample akagi64.exe\"", false},
						{"echo-argument", "cmd /c echo mimikatz.exe", false},
					} {
						t.Run(tc.name, func(t *testing.T) {
							action, found := gap2427AttackToolResult(t, a, p, connector, tc.command)
							want := "allow"
							if tc.match {
								want = gap2427Want(p)
							}
							if action != want || found != tc.match {
								t.Errorf("action %q, rule present %t; want %q, %t", action, found, want, tc.match)
							}
						})
					}
				})
			}
		})
	}
}

func TestGAP2427WindowsAttackToolGitBashScope(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "claudecode", "action")
		for _, row := range []struct {
			name, command string
			match         bool
		}{
			{"quoted executable", `'mimikatz.exe'`, true},
			{"double quoted executable", `"mimikatz.exe"`, true},
			{"search continuation", "grep -rn \\\n  mimikatz \\\n  logs/", false},
			{"quoted semicolon", `echo "x \" ; mimikatz.exe y \" z"`, false},
		} {
			action, raw := listPrefixHookPost(t, a, "claudecode", "Bash", row.command, p.managed)
			found := slices.Contains(listPrefixFindingRules(t, raw), gap2427NamedTool)
			want := "allow"
			if row.match {
				want = gap2427Want(p)
			}
			if action != want || found != row.match {
				t.Errorf("%s %s: action %q, rule %t; want %q, %t", p.name, row.name, action, found, want, row.match)
			}
		}
	}
}

func gap2427AttackToolResult(t *testing.T, a *APIServer, p gap0437Pack, connector, command string) (string, bool) {
	t.Helper()
	switch connector {
	case "openclaw":
		out := gap0437Inspect(t, a, "C:\\work", command)
		action, _ := out["action"].(string)
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return action, slices.Contains(listPrefixFindingRules(t, string(raw)), gap2427NamedTool)
	default:
		tool := "PowerShell"
		if connector == "codex" {
			tool = "Bash"
		}
		action, raw := listPrefixHookPost(t, a, connector, tool, command, p.managed)
		return action, slices.Contains(listPrefixFindingRules(t, raw), gap2427NamedTool)
	}
}
