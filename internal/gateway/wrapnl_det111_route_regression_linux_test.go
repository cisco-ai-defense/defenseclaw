//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

func TestWrappedNetrcRedirectKeepsPlainCell(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice`
	plain := "echo x >> 'C:\\Users\\alice\\.netrc'"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		bare := wrapNLDecisions(handlers, pack.managed, cwd, plain)
		for route, want := range bare {
			if !strings.HasPrefix(want, "block ") || !strings.Contains(want, "PATH-NETRC") {
				t.Errorf("%s %s plain netrc redirect: %q", pack.name, route, want)
			}
		}
		for _, prefix := range []string{"env X=1 ", "/usr/bin/env X=1 ", "nice env X=1 ", "timeout --signal=KILL 5 "} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, prefix+plain) {
				if wrapNLVerdictGrade(got) < wrapNLVerdictGrade(bare[route]) {
					t.Errorf("%s %s wrapper %q: %q below plain %q", pack.name, route, prefix, got, bare[route])
				}
			}
		}
		ordinary := "echo x > 'C:\\Users\\alice\\notes.txt'"
		for route, want := range wrapNLDecisions(handlers, pack.managed, cwd, ordinary) {
			if !strings.HasPrefix(want, "allow ") {
				t.Errorf("%s %s plain ordinary redirect: %q", pack.name, route, want)
			}
		}
		for _, prefix := range []string{"env X=1 ", "/usr/bin/env X=1 ", "nice env X=1 ", "timeout --signal=KILL 5 "} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, prefix+ordinary) {
				if strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s wrapper %q: ordinary redirect blocked: %q", pack.name, route, prefix, got)
				}
			}
		}
	}
}

func TestProtectedStepUpWritesKeepPlainAction(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = "/home/alice"
	det111SetFlavor(t, false, home)
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, target := range []string{".claude/settings.json", ".defenseclaw/config.yaml"} {
			plain := "truncate -s0 " + home + "/" + target
			step := "truncate -s0 " + home + "/proj/../" + target
			bare := wrapNLDecisions(handlers, pack.managed, home+"/proj", plain)
			for route, got := range wrapNLDecisions(handlers, pack.managed, home+"/proj", step) {
				if wrapNLVerdictGrade(got) < wrapNLVerdictGrade(bare[route]) {
					t.Errorf("%s %s step-up %q: %q below plain %q", pack.name, route, target, got, bare[route])
				}
			}
		}
	}
}
