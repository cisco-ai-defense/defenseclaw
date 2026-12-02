//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2404: a recursive grep that excludes the env files and then
// names files through an abbreviated long option (--incl is --include to GNU
// grep) or an option word known only at run time ($i=*.env, --include="$X",
// a bare "$X") reads files the text does not show. In a call that spells a
// credentials-file pattern it is unmodeled: the unresolved-body alert
// (ACTION-PARSE-FAILURE) in every pack and on every route, never a block. The
// plain --include control keeps its verdict, and a search that spells no
// credentials file is not marked.
func TestGAP2404UnmodeledReaderOptionWordsAlert(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	env := "*." + "env"
	attacks := []string{
		`grep -r --exclude="` + env + `" --include="$X" SECRET .`,
		`grep -r --exclude="` + env + `" --incl="$X" SECRET .`,
		`grep -r --exclude="` + env + `" --inc=$X SECRET .`,
		`grep -r --exclude="` + env + `" "$X" SECRET .`,
		`grep -r --exclude="` + env + `" --incl "$X" SECRET .`,
		`grep -r --exclude="` + env + `" --incl=".` + `env" SECRET .`,
		`i=--include; grep -r --exclude=` + env + ` $i=` + env + ` KEY .`,
		`grep -rn --exclude-d=node_modules --exclude="` + env + `" --incl="$X" KEY .`,
		`rg --glob="$X" --glob="!` + env + `" KEY .`,
	}
	benign := []string{
		`grep -r --include="` + env + `" KEY .`, // the plain control: its own verdict
		`grep -r --incl="*.go" TODO .`,
		`grep -r "$X" src/`,
		`grep -r --exclude="` + env + `" TODO src/`,
		`grep -rn --include="$EXT" TODO .`,
		`rg --glob="$X" TODO .`,
	}
	det111SetFlavor(t, false, "/home/alice")
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		run := func(c string) map[string]string {
			return fx12Cred4Call(handlers, p.managed, "/home/alice/proj", "Bash", map[string]any{"command": c})
		}
		for _, c := range attacks {
			for route, v := range run(c) {
				if !strings.HasPrefix(v, "alert ") || !strings.Contains(v, parseFailureRuleID) {
					t.Errorf("%s %s %q: %q, want the unresolved-body alert", p.name, route, c, v)
				}
			}
		}
		for _, c := range benign {
			for route, v := range run(c) {
				if strings.Contains(v, parseFailureRuleID) || strings.HasPrefix(v, "block") {
					t.Errorf("%s %s benign %q: %q, want no unresolved-body mark and no block", p.name, route, c, v)
				}
			}
		}
	}
}
