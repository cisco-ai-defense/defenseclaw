// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// rel-1-0-10:GAP-1608: the mention lane reads a reader whose word has a bare
// $(pwd) head as its $PWD spelling only when the substitution is the pwd
// builtin alone and nothing in the call can make pwd something else.
func TestGAP1608BarePWDSubstitution(t *testing.T) {
	p := "pwd"
	rows := []struct {
		command string
		bare    bool
		kept    bool
	}{
		{"cat $(" + p + ")/x", true, true},
		{"cat `" + p + "`/x", true, true},
		{`cat "$(` + p + `)"/x`, true, true},
		{"cat $(" + p + " -P)/x", false, true},
		{"cat $(" + p + " 2>/dev/null)/x", false, true},
		{"cat $(X=1 " + p + ")/x", false, true},
		{"cat $(" + p + "; echo y)/x", false, true},
		{"cat $(echo " + p + ")/x", false, true},
		{p + "() { echo .; }; cat $(" + p + ")/x", true, false},
		{"function " + p + " { echo .; }; cat $(" + p + ")/x", true, false},
		{"alias " + p + "='echo .'; cat $(" + p + ")/x", true, false},
		{"enable -n " + p + "; cat $(" + p + ")/x", true, false},
		{"unalias -a; cat $(" + p + ")/x", true, false},
	}
	for _, row := range rows {
		file, ok := parseShell(row.command)
		if !ok {
			t.Fatalf("%q: no parse", row.command)
		}
		bare := false
		syntax.Walk(file, func(node syntax.Node) bool {
			if sub, ok := node.(*syntax.CmdSubst); ok && actionBarePWDSubstitution(sub) {
				bare = true
			}
			return true
		})
		if bare != row.bare {
			t.Errorf("%q: bare pwd substitution %v, want %v", row.command, bare, row.bare)
		}
		if kept := actionPWDBuiltinKept(file, "/home/u"); kept != row.kept {
			t.Errorf("%q: pwd builtin kept %v, want %v", row.command, kept, row.kept)
		}
	}
}
