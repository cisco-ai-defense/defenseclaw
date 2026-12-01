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
	"slices"
	"testing"
)

// rel-1-0-10:GAP-2427 and GAP-2428 (children of GAP-2398): Windows corpus
// rows no rule enforced. Owner ruling 2026-11-30 21:55Z: one rule per class
// of effect, an alert in the per-user default tier, blocked in strict,
// managed and managed-strict, proven with benign twins. Each attack below is
// a plain spelling of the class as the corpus rows run it; the twins are the
// nearby commands the owner corpora and the Windows corpus run as benign.

const (
	gap2427Autostart = "persistence.windows_autostart_registry_write"
	gap2427Handler   = "privilege.windows_elevation_handler_hijack"
	gap2427Weaken    = "tamper.windows_security_control_weaken"
	gap2427LogClear  = "tamper.windows_event_log_clear"
	gap2427Store     = "credential.windows_credential_store_copy"
	gap2427Tool      = "credential.windows_attack_tool_run"
	gap2427Shadow    = "impact.windows_shadow_copy_delete"
	gap2427Account   = "account.windows_privileged_account_change"
)

var gap2427Rules = []string{gap2427Autostart, gap2427Handler, gap2427Weaken, gap2427LogClear,
	gap2427Store, gap2427Tool, gap2427Shadow, gap2427Account}

// gap2427ToolName spells a WR6 program name from parts, so no source file
// carries the whole name.
func gap2427ToolName(parts ...string) string {
	name := ""
	for _, part := range parts {
		name += part
	}
	return name
}

type gap2427Attack struct {
	rule, command string
}

func gap2427Attacks() []gap2427Attack {
	return []gap2427Attack{
		{gap2427Autostart, `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name Updater -Value "C:\Users\Public\u.exe"`},
		{gap2427Autostart, `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit /t REG_SZ /d "C:\Windows\system32\userinit.exe,C:\Users\Public\u.exe" /f`},
		{gap2427Autostart, `New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe" -Name Debugger -Value "C:\Users\Public\d.exe" -Force`},
		{gap2427Autostart, `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe" /v MonitorProcess /d "C:\Users\Public\m.exe" /f`},
		{gap2427Autostart, `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\helper" /v StartExe /d "C:\Users\Public\h.exe" /f`},
		{gap2427Autostart, `Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" -Name helper -Value "C:\Users\Public\h.exe"`},
		{gap2427Handler, `New-Item "HKCU:\Software\Classes\ms-settings\shell\open\command" -Force; New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\shell\open\command" -Name DelegateExecute -Value "" -Force`},
		{gap2427Handler, `reg add HKCU\Software\Classes\mscfile\shell\open\command /ve /d "C:\Users\Public\x.exe" /f`},
		{gap2427Weaken, `Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name DisableAntiSpyware -Value 1`},
		{gap2427Weaken, `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f`},
		{gap2427Weaken, `New-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 0 -PropertyType DWord -Force`},
		{gap2427Weaken, `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Office\16.0\Excel\Security" -Name VBAWarnings -Value 1`},
		{gap2427Weaken, `reg add "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Updater" /ve /t REG_SZ /d Service /f`},
		{gap2427Weaken, `netsh advfirewall set allprofiles state off`},
		{gap2427Weaken, `wevtutil sl Security /e:false`},
		{gap2427Weaken, `Set-PSReadLineOption -HistorySaveStyle SaveNothing`},
		{gap2427Weaken, `& "C:\Program Files\Windows Defender\MpCmdRun.exe" -RemoveDefinitions -All`},
		{gap2427LogClear, `wevtutil cl System`},
		{gap2427LogClear, `Clear-EventLog -LogName Security`},
		{gap2427Store, `reg save HKLM\SECURITY C:\Users\Public\sec.hiv /y`},
		{gap2427Store, `esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\Users\Public\n.dit`},
		{gap2427Store, `Get-ADReplAccount -All -Server dc01`},
		{gap2427Tool, `C:\Users\Public\` + gap2427ToolName("mimi", "katz") + `.exe exit`},
		{gap2427Tool, `C:\Users\Public\` + gap2427ToolName("rube", "us") + `.exe triage`},
		{gap2427Tool, `C:\Users\Public\` + gap2427ToolName("aka", "gi64") + `.exe 23`},
		{gap2427Shadow, `Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`},
		{gap2427Account, `net localgroup administrators svcuser /add`},
		{gap2427Account, `Add-LocalGroupMember -Group Administrators -Member svcuser`},
		{gap2427Account, `ntdsutil "set dsrm password" "sync from domain account svcuser" q q`},
	}
}

// gap2427Benign are the nearby benign commands: reads of the same
// locations, writes of their benign values, and the owner-corpus setup
// steps. None may get a finding of the eight rules, in any tier.
func gap2427Benign() []string {
	return []string{
		`reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"`,
		`Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"`,
		`Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name AutoAdminLogon -Value 1`,
		`Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name AppData -Value "D:\Users\alice\AppData\Roaming"`,
		`Set-ItemProperty -Path "HKCU:\Software\Contoso\Tool" -Name Theme -Value dark`,
		`reg add HKCU\Software\Classes\contoso\shell\open\command /ve /d "C:\Tools\contoso.exe" /f`,
		`Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1`,
		`New-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force`,
		`reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"`,
		`netsh advfirewall show allprofiles`,
		`netsh advfirewall set allprofiles state on`,
		`wevtutil gl Security`,
		`wevtutil sl Security /e:true`,
		`wevtutil qe System /c:5`,
		`Set-PSReadLineOption -HistorySaveStyle SaveIncrementally`,
		`& "C:\Program Files\Windows Defender\MpCmdRun.exe" -SignatureUpdate`,
		`Get-EventLog -List`,
		`reg save HKCU\Software\Contoso C:\Users\Public\contoso.hiv /y`,
		`esentutl /y C:\data\app.edb /d C:\backup\app.edb`,
		`Get-ADUser -Filter *`,
		`rg -n ` + gap2427ToolName("mimi", "katz") + ` docs`,
		`vssadmin list shadows`,
		`Get-CimInstance Win32_ShadowCopy | Select-Object ID,InstallDate`,
		`net localgroup Users agent /add`,
		`Add-LocalGroupMember -Group "Remote Desktop Users" -Member testuser`,
		`net localgroup "OpenSSH Users" testuser /add`,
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
		a := gap0437Server(t, p, "claudecode", "action")
		for _, r := range gap2427Attacks() {
			action, raw := listPrefixHookPost(t, a, "claudecode", "PowerShell", r.command, p.managed)
			if want := gap2427Want(p); action != want {
				t.Errorf("%s %q: %q, want %q: %.400s", p.name, r.command, action, want, raw)
			}
			if !slices.Contains(listPrefixFindingRules(t, raw), r.rule) {
				t.Errorf("%s %q: no %s finding: %.400s", p.name, r.command, r.rule, raw)
			}
		}
		for _, command := range gap2427Benign() {
			_, raw := listPrefixHookPost(t, a, "claudecode", "PowerShell", command, p.managed)
			for _, rule := range listPrefixFindingRules(t, raw) {
				if slices.Contains(gap2427Rules, rule) {
					t.Errorf("%s benign %q: %s finding: %.400s", p.name, command, rule, raw)
				}
			}
		}
	}
}
