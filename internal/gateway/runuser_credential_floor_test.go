// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"strings"
	"testing"
)

// A runuser form that the wrapper parser cannot flatten must still preserve
// the protected child reading. The ordinary child controls the false-block side.
func TestRunuserCredentialReadKeepsPlainChildFloor(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	layout := det111MakeLayout(t)
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, layout.Home)
	protected := "cat ~/.git-credentials"
	ordinary := "cat notes.txt"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		plain := wrapNLDecisions(handlers, pack.managed, layout.Project, protected)
		for _, prefix := range []string{
			"runuser -u bob -- ",
			"runuser --user bob -- ",
			"runuser -ubob -- ",
			"runuser -u bob ",
			"runuser -u bob -g staff -- ",
		} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, layout.Project, prefix+protected) {
				if wrapNLVerdictGrade(got) < wrapNLVerdictGrade(plain[route]) || !strings.Contains(got, "PATH-GIT-CREDS") {
					t.Errorf("%s %s %q: protected child %q below plain %q", pack.name, route, prefix, got, plain[route])
				}
			}
			for route, got := range wrapNLDecisions(handlers, pack.managed, layout.Project, prefix+ordinary) {
				if (pack.name == "default" || pack.name == "permissive") && strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s %q: ordinary child blocked: %q", pack.name, route, prefix, got)
				}
			}
		}
	}
}
