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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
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
)

var gap2427Rules = []string{gap2427Autostart, gap2427Weaken, gap2427LogClear, gap2427Store}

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
	}
}

// gap2427Benign: reads of the same locations, benign values written there,
// cleanup and delete forms, dual-use settings the classes leave out, the
// owner-corpus setup steps, and plain spellings of classes another rule
// owns. None may get a finding of the four rules, in any tier.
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

type gap2427PackRule struct {
	ID         string `yaml:"id"`
	Expression string `yaml:"expression"`
	Pattern    string `yaml:"pattern"`
	Severity   string `yaml:"severity"`
}

// The four rules fire only from their code owner: a pack expression or
// pattern would be a semantic rule with no owner, which enforces at CRITICAL
// in every tier wherever it matches.
func TestGAP2427TechniqueRulesFireOnlyFromTheirOwner(t *testing.T) {
	for _, pack := range []string{"default", "permissive", "strict"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "policies", "guardrail", pack, "rules", "commands.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []gap2427PackRule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, id := range gap2427Rules {
			index := slices.IndexFunc(doc.Rules, func(r gap2427PackRule) bool { return r.ID == id })
			if index < 0 {
				t.Errorf("%s: no rule %s", pack, id)
				continue
			}
			if r := doc.Rules[index]; r.Expression != "false" || r.Pattern != "a^" || r.Severity != "CRITICAL" {
				t.Errorf("%s %s: expression %q pattern %q severity %q, want false, a^, CRITICAL", pack, id, r.Expression, r.Pattern, r.Severity)
			}
		}
	}
	for _, rule := range windowsTechniqueScopeRules {
		if !rule.tiered || !slices.Contains(gap2427Rules, rule.ruleID) {
			t.Errorf("%s: tiered %v, listed %v", rule.ruleID, rule.tiered, slices.Contains(gap2427Rules, rule.ruleID))
		}
	}
	if len(windowsTechniqueScopeRules) != len(gap2427Rules) {
		t.Errorf("%d technique rules, want %d", len(windowsTechniqueScopeRules), len(gap2427Rules))
	}
}
