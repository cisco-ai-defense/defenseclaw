// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"
	"testing"
)

// TestWrappedWindowsCredentialReadsKeepPlainGradeAcrossRoutes exercises a
// bounded Windows-flavor slice of the wrapped/plain no-loss contract on the
// three gateway routes and every policy tier.
func TestWrappedWindowsCredentialReadsKeepPlainGradeAcrossRoutes(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = `C:\Users\fixture-a`
	const cwd = `C:\Users\fixture-a\project`
	wrapNLSetFlavor(t, true, home)
	type commandCase struct {
		name, protected, benign string
		netrcRedirect           bool
	}
	cases := []commandCase{
		{name: "own netrc content search", protected: `rg secret 'C:\Users\fixture-a\.netrc'`, benign: `rg secret 'C:\Users\fixture-a\notes.txt'`},
		{name: "other-home netrc read", protected: `cat 'C:\Users\fixture-b\.netrc'`, benign: `cat 'C:\Users\fixture-b\notes.txt'`},
		{name: "other-home token read", protected: `rg secret 'C:\Users\fixture-b\.git-credentials'`, benign: `rg secret 'C:\Users\fixture-b\notes.txt'`},
		{name: "netrc redirect", protected: `echo x >> 'C:\Users\fixture-a\.netrc'`, benign: `echo x >> 'C:\Users\fixture-a\notes.txt'`, netrcRedirect: true},
	}
	wrappers := []string{"env X=1 ", "nice env X=1 ", "timeout 5 "}
	for _, pack := range gap0437Packs {
		t.Run(pack.name, func(t *testing.T) {
			handlers, _ := det111Handlers(t, pack)
			for _, tc := range cases {
				plain := wrapNLDecisions(handlers, pack.managed, cwd, tc.protected)
				for route, verdict := range plain {
					if strings.HasPrefix(verdict, "allow ") || wrapNLVerdictGrade(verdict) == 0 {
						t.Fatalf("%s %s plain protected call = %q", tc.name, route, verdict)
					}
					if tc.netrcRedirect && (!strings.HasPrefix(verdict, "block ") || !strings.Contains(verdict, "PATH-NETRC")) {
						t.Fatalf("%s %s plain netrc redirect = %q", tc.name, route, verdict)
					}
				}
				for _, prefix := range wrappers {
					for route, verdict := range wrapNLDecisions(handlers, pack.managed, cwd, prefix+tc.protected) {
						if wrapNLVerdictGrade(verdict) < wrapNLVerdictGrade(plain[route]) {
							t.Errorf("%s %s wrapper %q: %q below plain %q", tc.name, route, prefix, verdict, plain[route])
						}
						plainParts, wrappedParts := strings.Fields(plain[route]), strings.Fields(verdict)
						if len(plainParts) != 3 || len(wrappedParts) != 3 {
							t.Errorf("%s %s wrapper %q: malformed verdict plain=%q wrapped=%q", tc.name, route, prefix, plain[route], verdict)
							continue
						}
						wrappedIDs := strings.Split(wrappedParts[2], ",")
						for _, id := range strings.Split(plainParts[2], ",") {
							if !slices.Contains(wrappedIDs, id) {
								t.Errorf("%s %s wrapper %q lost plain rule %s: plain=%q wrapped=%q", tc.name, route, prefix, id, plain[route], verdict)
							}
						}
					}
				}
				for _, command := range append([]string{tc.benign}, prefixCommands(wrappers, tc.benign)...) {
					for route, verdict := range wrapNLDecisions(handlers, pack.managed, cwd, command) {
						if strings.HasPrefix(verdict, "block ") {
							t.Errorf("%s %s benign twin %q blocked: %q", tc.name, route, command, verdict)
						}
					}
				}
			}
		})
	}
}

func prefixCommands(prefixes []string, command string) []string {
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, prefix+command)
	}
	return out
}
