// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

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
