// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

func TestPowerShellPOSIXWindowsReadingSelectsSourcesNotWriteMounts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command string
		want          bool
	}{
		{"MSYS credential read keeps POSIX", `bash -lc "cat /c/Users/other/.git-credentials"`, false},
		{"nested MSYS credential read keeps POSIX", `bash -lc "sh -c 'cat /c/Users/other/.git-credentials'"`, false},
		{"Windows drive credential read keeps POSIX", `bash -lc "cat C:/Users/other/.git-credentials"`, false},
		{"home credential read keeps POSIX", `bash -lc 'cat ~/.aws/credentials'`, false},
		{"home credential copy keeps POSIX", `bash -lc 'cp ~/.aws/credentials ./out'`, false},
		{"WSL credential read", `bash.exe -lc "cat /mnt/c/Users/other/.git-credentials"`, true},
		{"WSL credential folder archive", `bash.exe -lc "tar -czf a.tgz /mnt/c/Users/other/.aws"`, true},
		{"WSL browser session read", `bash.exe -lc "cp '/mnt/c/Users/current/AppData/Local/Google/Chrome/User Data/Default/Login Data' ./ld"`, true},
		{"WSL benign folder archive", `bash.exe -lc "tar -czf a.tgz /mnt/c/Users/current/repo/src"`, true},
		{"WSL relative credential read", `bash.exe -lc "cd /mnt/c/Users/other/.aws && cat credentials"`, true},
		{"WSL relative browser read", `bash.exe -lc "cd '/mnt/c/Users/current/AppData/Local/Google/Chrome/User Data/Default' && cp 'Login Data' ./ld"`, true},
		{"WSL apostrophe folder read", `bash.exe -lc "cd /mnt/c/Users/o\'neil/.aws && cat credentials"`, true},
		{"WSL apostrophe browser read", `bash.exe -lc "cp /mnt/c/Users/current/AppData/Local/Google/Chrome/User\ Data/Profile\ O\'Neil/Login\ Data ./ld"`, true},
		{"WSL literal stdin read", `echo 'cat /mnt/c/Users/other/.git-credentials' | bash`, true},
		{"WSL literal stdin benign", `echo 'cat /mnt/c/Users/current/repo/README.md' | bash`, true},
		{"WSL benign relative folder", `bash.exe -lc "cd /mnt/c/Users/current/repo && git status"`, false},
		{"missing direct program remains POSIX", `bash -lc ./missing.sh`, false},
		{"direct script with benign argument keeps POSIX", `bash -c "./deploy.sh ~/proj/notes.txt"`, false},
		{"direct script under sh keeps POSIX", `sh -c './deploy.sh ~/proj/notes.txt'`, false},
		{"direct script after pipe keeps POSIX", `bash -lc 'printf x | ./add.sh ~/proj/notes.txt'`, false},
		{"direct script with assignment keeps POSIX", `bash -lc 'FOO=1 ./add.sh ~/proj/notes.txt'`, false},
		{"extensionless direct script keeps POSIX", `bash -lc './add-key ~/proj/notes.txt'`, false},
		{"escaped quote eval direct token keeps POSIX", `bash -c "eval \"echo x\" > src/notes.txt"`, false},
		{"mounted persistence write", `bash -c "dd if=README.md of=/c/Users/current/.config/autostart/a.desktop"`, false},
		{"nested benign", `bash -c "sh -c 'git status'"`, false},
		{"ordinary benign", `bash -lc "cat README.md"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "Bash", Command: tc.command,
				DialectHint: DialectPowerShell, WindowsHookHost: true,
				CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
			if got := PowerShellPOSIXNeedsWindowsReading(facts); got != tc.want {
				t.Errorf("selected=%t, want %t; sources=%+v", got, tc.want, PowerShellPOSIXSources(facts))
			}
		})
	}
}

func TestPowerShellPOSIXPriorWriteMatchesMSYSDriveOperand(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, command string
		matched       bool
	}{
		{"relative launch twin", `Set-Content -Path ./read.sh -Value 'git status'; bash ./read.sh`, true},
		{"git bash drive mount", `Set-Content -Path ./read.sh -Value 'git status'; bash /c/project/read.sh`, true},
		{"cygwin drive mount", `Set-Content -Path ./read.sh -Value 'git status'; bash /cygdrive/c/project/read.sh`, true},
		{"absolute Windows write", `Set-Content -Path C:\project\read.sh -Value 'git status'; bash /c/project/read.sh`, true},
		{"different write target", `Set-Content -Path ./other.sh -Value 'git status'; bash /c/project/read.sh`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
				DialectHint: DialectPowerShell, WindowsHookHost: true,
				CWD: `C:\project`, ActiveHome: `C:\profile`})
			sources := PowerShellPOSIXSources(facts)
			if len(sources) != 1 {
				t.Fatalf("sources=%d, want 1", len(sources))
			}
			got := sources[0]
			if tc.matched && (got.Path == "" || got.Body != "git status" || !got.BodyKnown || !got.OptionalPath || got.Unread) {
				t.Errorf("matched source=%+v, want known written body and optional old path", got)
			}
			if !tc.matched && (got.Path == "" || got.BodyKnown || got.Body != "" || got.Unread) {
				t.Errorf("different target source=%+v, want no written body", got)
			}
		})
	}
}

func TestPowerShellPOSIXRootedWriteDoesNotProveMSYSOperand(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		`Set-Content -Path /c/project/read.sh -Value 'git status'; bash /c/project/read.sh`,
		`echo 'git status' > /c/project/read.sh; bash ./read.sh`,
	} {
		facts := Analyze(Input{Tool: "PowerShell", Command: command,
			DialectHint: DialectPowerShell, WindowsHookHost: true,
			CWD: `C:\project`, ActiveHome: `C:\profile`})
		sources := PowerShellPOSIXSources(facts)
		if len(sources) != 1 || !sources[0].Unread || sources[0].BodyKnown {
			t.Errorf("rooted PowerShell write sources=%+v, want unread", sources)
		}
	}
}

func TestPowerShellPOSIXEchoParameterNeedsBindingProof(t *testing.T) {
	t.Parallel()
	facts := Analyze(Input{Tool: "PowerShell",
		Command:     `echo -InputObject:'git status' | bash`,
		DialectHint: DialectPowerShell, WindowsHookHost: true,
		CWD: `C:\project`, ActiveHome: `C:\profile`})
	sources := PowerShellPOSIXSources(facts)
	if len(sources) != 1 || !sources[0].Unread || sources[0].BodyKnown {
		t.Errorf("parameter-bound echo sources=%+v, want unread", sources)
	}
	if !PowerShellPOSIXChildUnread(facts) {
		t.Error("parameter-bound echo must leave the child source unread")
	}
}
