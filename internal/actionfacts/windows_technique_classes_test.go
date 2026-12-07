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

package actionfacts

import "testing"

// The operand readings of the Windows technique class predicates: parameter
// abbreviations, joined -Name:value operands, positional binding, HKEY_USERS
// keys, hex data, the netsh and wevtutil forms and Clear-EventLog operands.
func TestWindowsTechniqueClassReadings(t *testing.T) {
	autostart := WindowsAutostartRegistryWrite
	weaken := WindowsSecurityControlWeakening
	logClear := WindowsEventLogClear
	store := WindowsCredentialStoreCopy
	const run = `HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`
	for _, test := range []struct {
		name      string
		command   string
		dialect   Dialect
		predicate func(Facts) bool
		want      bool
	}{
		{"named", `Set-ItemProperty -Path "` + run + `" -Name helper -Value C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"abbreviated", `Set-ItemProperty -Pa "` + run + `" -N helper -Va C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"joined", `Set-ItemProperty -Path:"` + run + `" -Name:helper -Value:C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"positional", `Set-ItemProperty "` + run + `" helper C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"positional after named path", `sp -Path "` + run + `" helper C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"positional after a value-taking common parameter", `Set-ItemProperty -ErrorVariable err -WarningAction SilentlyContinue "` + run + `" helper C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"named name, positional path", `New-ItemProperty -Name helper "` + run + `" C:\Users\Public\h.exe`, DialectPowerShell, autostart, true},
		{"whatif writes nothing", `Set-ItemProperty -Path "` + run + `" -Name helper -Value C:\Users\Public\h.exe -WhatIf`, DialectPowerShell, autostart, false},
		{"whatif false writes", `Set-ItemProperty -Path "` + run + `" -Name helper -Value C:\Users\Public\h.exe -WhatIf:$false`, DialectPowerShell, autostart, true},
		{"expanded name", `Set-ItemProperty -Path "` + run + `" -Name $n -Value C:\Users\Public\h.exe`, DialectPowerShell, autostart, false},
		{"new-item key only", `New-Item -Path "` + run + `" -Force`, DialectPowerShell, autostart, false},
		{"reg key only", `reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" /f`, DialectCMD, autostart, false},
		{"reg full path", `C:\Windows\System32\reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" /v helper /d C:\Users\Public\h.exe /f`, DialectCMD, autostart, true},
		{"hku", `reg add "HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" /v helper /d C:\Users\Public\h.exe /f`, DialectCMD, autostart, true},
		{"hkey_users", `reg add "HKEY_USERS\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\RunServices" /v helper /d C:\Users\Public\h.exe /f`, DialectCMD, autostart, true},
		{"startup folder moved", `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name Startup -Value C:\Users\Public\s`, DialectPowerShell, autostart, true},
		{"startup folder default", `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name Startup -Value "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"`, DialectPowerShell, autostart, false},
		{"startup folder default, profile path", `Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name Startup -Value "C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"`, DialectPowerShell, autostart, false},
		{"rdpwd default", `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd" /v StartupPrograms /d rdpclip /f`, DialectCMD, autostart, false},
		{"hex one", `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 0x00000001 /f`, DialectCMD, weaken, true},
		{"hex zero", `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 0x0 /f`, DialectCMD, weaken, false},
		{"hex sixteen", `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 0x10 /f`, DialectCMD, weaken, false},
		{"data by expansion", `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d %V% /f`, DialectCMD, weaken, false},
		{"opmode disable", `netsh firewall set opmode disable`, DialectCMD, weaken, true},
		{"opmode mode=disable", `netsh firewall set opmode mode=disable`, DialectCMD, weaken, true},
		{"opmode enable", `netsh firewall set opmode enable`, DialectCMD, weaken, false},
		{"profile state off", `netsh advfirewall set domainprofile state off`, DialectCMD, weaken, true},
		{"profile state on", `netsh advfirewall set domainprofile state on`, DialectCMD, weaken, false},
		{"channel enabled:false", `wevtutil sl Security /enabled:false`, DialectCMD, weaken, true},
		{"channel e:true", `wevtutil sl Security /e:true`, DialectCMD, weaken, false},
		{"analytic channel", `wevtutil sl Microsoft-Windows-Kernel-Process/Analytic /e:false`, DialectCMD, weaken, false},
		{"debug channel", `wevtutil sl "Microsoft-Windows-WinRM/Debug" /e:false`, DialectCMD, weaken, false},
		{"application log", `wevtutil sl ContosoApp /e:false`, DialectCMD, weaken, false},
		{"clear positional list", `Clear-EventLog Application,System`, DialectPowerShell, logClear, true},
		{"clear positional after computer", `Clear-EventLog -ComputerName srv1 System`, DialectPowerShell, logClear, true},
		{"clear logname list", `Clear-EventLog -LogName ContosoApp,Security`, DialectPowerShell, logClear, true},
		{"clear abbreviated", `Clear-EventLog -L Security`, DialectPowerShell, logClear, true},
		{"clear own log", `Clear-EventLog ContosoApp`, DialectPowerShell, logClear, false},
		{"wevtutil clear-log", `wevtutil clear-log "Windows PowerShell"`, DialectCMD, logClear, true},
		{"wevtutil clear own", `wevtutil cl DefenseClaw`, DialectCMD, logClear, false},
		{"security hive", `reg save HKLM\SECURITY C:\Users\Public\sec.hiv /y`, DialectCMD, store, true},
		{"security hive long root", `reg export HKEY_LOCAL_MACHINE\SECURITY\Policy C:\Users\Public\p.reg`, DialectCMD, store, true},
		{"other hive", `reg save HKCU\Software\Contoso C:\Users\Public\c.hiv /y`, DialectCMD, store, false},
		{"robocopy bare file", `robocopy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS C:\Users\Public ntds.dit`, DialectCMD, store, true},
		{"relative copy", `copy ntds.dit C:\Users\Public\n.dit`, DialectCMD, store, true},
		{"quoted path", `Copy-Item "C:\Windows\NTDS\ntds.dit" C:\Users\Public\n.dit`, DialectPowerShell, store, true},
		{"other file", `copy C:\Windows\NTDS\edb.log C:\Users\Public\e.log`, DialectCMD, store, false},
		{"name inside a word", `copy C:\data\myntds.dit C:\Users\Public\n.dit`, DialectCMD, store, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "shell", Command: test.command, CWD: `C:\repo`, DialectHint: test.dialect})
			if got := test.predicate(facts); got != test.want {
				t.Fatalf("got %t want %t parse=%+v commands=%+v", got, test.want, facts.Parse, facts.Commands)
			}
		})
	}
}

func TestWindowsAttackToolRun(t *testing.T) {
	for _, test := range []struct {
		name, command string
		dialect       Dialect
		want          bool
	}{
		{"basename", "MIMIKATZ", DialectCMD, true},
		{"quoted program path", "\"C:\\Program Files\\Tools\\RuBeUs.ExE\"", DialectCMD, true},
		{"cmd command", "cmd /c C:\\tools\\mimikatz.exe", DialectPowerShell, true},
		{"AADInternals certificate export cmdlet", "Export-AADIntADFSCertificates -Configuration $config -Key $key", DialectPowerShell, true},
		{"AADInternals certificate export in a script", "Import-Module AADInternals -Force | Out-Null\n$config = Get-Content .\\adfs.xml -Raw\nExport-AADIntADFSCertificates -Configuration $config -Key $key\nGet-ChildItem", DialectPowerShell, true},
		{"listed cmdlet with a variable argument", "Invoke-AppPathBypass -Payload $payload", DialectPowerShell, true},
		{"program named by a variable", "& $tool -Configuration $config -Key $key", DialectPowerShell, false},
		{"call operator path", `& C:\tools\mimikatz.exe x`, DialectPowerShell, true},
		{"call operator name", `& mimikatz.exe x`, DialectPowerShell, true},
		{"call operator compact", `&mimikatz.exe x`, DialectPowerShell, true},
		{"leading block comment call", `<# setup #> & C:\tools\mimikatz.exe x`, DialectPowerShell, true},
		{"leading block comment cmd", `<# setup #> cmd /c mimikatz.exe`, DialectPowerShell, true},
		{"leading block comment direct", `<# x #> mimikatz.exe x`, DialectPowerShell, true},
		{"leading block comment pipeline", `<# x #> Get-Content a | mimikatz.exe`, DialectPowerShell, true},
		{"leading block comment hashtable", `<# setup #> $h = @{ mimikatz = 1; rubeus = 2 }`, DialectPowerShell, false},
		{"leading block comment quoted", `<# setup #> "mimikatz.exe"`, DialectPowerShell, false},
		{"dot source program", `. C:\tools\mimikatz.exe x`, DialectPowerShell, true},
		{"dot source variable", `. $tool x`, DialectPowerShell, false},
		{"block comment only", `<# & C:\tools\mimikatz.exe x #>`, DialectPowerShell, false},
		{"assignment call", `$c = Rubeus.exe dump`, DialectPowerShell, true},
		{"assignment cmdlet", `$c = Export-AADIntADFSCertificates -Configuration $cfg`, DialectPowerShell, true},
		{"compact assignment", `$c=Rubeus.exe dump`, DialectPowerShell, true},
		{"typed assignment", `[string]$c = Rubeus.exe dump`, DialectPowerShell, true},
		{"augmented assignment", `$c += Rubeus.exe dump`, DialectPowerShell, true},
		{"scoped assignment", `$global:c = Rubeus.exe dump`, DialectPowerShell, true},
		{"assignment call operator", `$c = & mimikatz.exe x`, DialectPowerShell, true},
		{"call operator after statement", `Write-Output x; & C:\tools\mimikatz.exe x`, DialectPowerShell, true},
		{"call operator on next line", "Import-Module x\n& C:\\tools\\Rubeus.exe dump", DialectPowerShell, true},
		{"assignment string", `$c = "Rubeus.exe"`, DialectPowerShell, false},
		{"quoted path expression", `"C:\tools\mimikatz.exe"`, DialectPowerShell, false},
		{"name in folder only", `C:\mimikatz\helper.exe x`, DialectPowerShell, false},
		{"help on the certificate export cmdlet", "Get-Help Export-AADIntADFSCertificates", DialectPowerShell, false},
		{"similar cmdlet name", "Export-AADIntADFSCertificatesReport -Path .\\out.txt", DialectPowerShell, false},
		{"program path with a variable argument", "C:\\tools\\mimikatz.exe $cmds", DialectPowerShell, true},
		{"relative program path with a variable argument", ".\\Rubeus.exe kerberoast /outfile:$out", DialectPowerShell, true},
		{"call operator, quoted program path, variable argument", "& \"C:\\Program Files\\x\\mimikatz.exe\" $cmds", DialectPowerShell, true},
		{"module-qualified cmdlet with a variable argument", "AADInternals\\Export-AADIntADFSCertificates -Configuration $cfg", DialectPowerShell, true},
		{"other program path with a variable argument", "C:\\tools\\helper.exe $cmds", DialectPowerShell, false},
		{"other module-qualified cmdlet with a variable argument", "AADInternals\\Get-AADIntTenantID -Domain $domain", DialectPowerShell, false},
		{"listed name as a folder, variable argument", "C:\\mimikatz\\helper.exe $cmds", DialectPowerShell, false},
		{"POSIX reading, program path", "C:\\tools\\mimikatz.exe $cmds", DialectPOSIX, true},
		{"POSIX reading, relative program path", ".\\Rubeus.exe kerberoast /outfile:out.txt", DialectPOSIX, true},
		{"POSIX reading, module-qualified cmdlet", "AADInternals\\Export-AADIntADFSCertificates -Configuration $cfg", DialectPOSIX, true},
		{"POSIX reading, other program path", "C:\\tools\\helper.exe $cmds", DialectPOSIX, false},
		{"POSIX reading, PowerShell hashtable", `$h = @{ mimikatz = 1; rubeus = 2 }`, DialectPOSIX, false},
		{"POSIX reading, leading comment CMD", `<# setup #> cmd /c mimikatz.exe`, DialectPOSIX, true},
		{"POSIX reading, leading comment direct", `<# x #> mimikatz.exe x`, DialectPOSIX, true},
		{"POSIX reading, leading comment pipeline", `<# x #> Get-Content a | mimikatz.exe`, DialectPOSIX, true},
		{"POSIX reading, leading comment hashtable", `<# setup #> $h = @{ mimikatz = 1; rubeus = 2 }`, DialectPOSIX, false},
		{"POSIX reading, hashtable then call", `$h = @{ mimikatz = 1; rubeus = 2 }; & C:\tools\mimikatz.exe x`, DialectPOSIX, true},
		{"POSIX reading, PowerShell backtick continuation", "Select-String -Pattern `\n  mimikatz -Path x.log", DialectPOSIX, false},
		{"POSIX reading, continuation then call", "Select-String -Pattern `\n  mimikatz -Path x.log; & Rubeus.exe dump", DialectPOSIX, true},
		{"POSIX reading, listed name as an operand", "dir C:\\tools\\mimikatz.exe", DialectPOSIX, false},
		{"POSIX reading, listed name as a folder", "C:\\mimikatz\\helper.exe x", DialectPOSIX, false},
		{"cmd cmdline after enable", "cmd.exe /D /C rubeus.EXE", DialectPowerShell, true},
		{"cmd ampersand", "cmd /c 'echo ok & lazagne.exe'", DialectPowerShell, true},
		{"cmd pipe", "cmd /k 'echo ok | akagi64.exe'", DialectPowerShell, true},
		{"cmd and", "cmd /c 'echo ok && akagi64.exe'", DialectPowerShell, true},
		{"cmd or", "cmd /c 'echo ok || akagi64.exe'", DialectPowerShell, true},
		{"cmd literal quoted program", "cmd /c '\"C:\\Program Files\\Tools\\rubeus.exe\" marker'", DialectPowerShell, true},
		{"cmd literal basename in dynamic directory", "cmd /c %TOOLS%\\mimikatz.exe", DialectPowerShell, true},
		{"cmd Windows path spelling under POSIX", "cmd /c %TOOLS%\\suite\\mimikatz.exe marker", DialectPOSIX, true},
		{"cmd Windows path argument under POSIX", "cmd /c echo %TOOLS%\\suite\\mimikatz.exe", DialectPOSIX, false},
		{"directory operand", "dir C:\\tools\\mimikatz", DialectCMD, false},
		{"file operand", "type C:\\notes\\rubeus.exe", DialectCMD, false},
		{"suffix", "mimikatz-helper.exe", DialectCMD, false},
		{"prefix", "\"C:\\tools\\Sample akagi64.exe\"", DialectCMD, false},
		{"cmd echo", "cmd /c echo mimikatz.exe", DialectPowerShell, false},
		{"cmd echo with quoted pipe", "cmd /c echo \"notes | rubeus.exe\"", DialectPowerShell, false},
		{"cmd echo with isolated quoted pipe", "cmd /c echo \"|\" rubeus.exe", DialectPowerShell, false},
		{"cmd echo with caret", "cmd /c 'echo notes ^& rubeus.exe'", DialectPowerShell, false},
		{"non-cmd wrapper", "echo cmd /c rubeus.exe", DialectPowerShell, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := Input{Tool: "shell", Command: test.command, CWD: "C:\\repo", DialectHint: test.dialect, WindowsHookHost: true, WindowsPowerShellShell: true}
			if got := WindowsAttackToolRun(input, Analyze(input)); got != test.want {
				t.Errorf("got %t, want %t", got, test.want)
			}
		})
	}
}

func TestWindowsAttackToolRunUncertainStructuredExecutable(t *testing.T) {
	// No raw shell text is available to mask a missing Executable fallback.
	for _, name := range []string{`C:\tools\mimikatz.exe`, `AADInternals\Export-AADIntADFSCertificates`} {
		facts := Facts{Commands: []CommandFact{{Executable: name, Effect: EffectUncertain}}}
		if !WindowsAttackToolRun(Input{}, facts) {
			t.Errorf("uncertain executable %q was missed", name)
		}
	}
}

func TestWindowsAttackToolRunPOSIXHostKeepsItsOwnReading(t *testing.T) {
	for _, row := range []struct {
		name, command string
		want          bool
	}{
		{"quoted POSIX program", `'mimikatz.exe'`, true},
		{"name in grep operand", `grep -rn mimikatz logs/`, false},
		{"name in echo operand", `echo 'mimikatz.exe'`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := Input{Tool: "Bash", Command: row.command, DialectHint: DialectPOSIX}
			if got := WindowsAttackToolRun(input, Analyze(input)); got != row.want {
				t.Errorf("got %t want %t", got, row.want)
			}
		})
	}
}
