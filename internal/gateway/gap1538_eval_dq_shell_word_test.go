// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"strconv"
	"testing"
)

// TestGAP1538EvalDoubleQuotedShellWordGetsTheLiteralShellVerdict is
// rel-1-0-10:GAP-1538: eval of a double-quoted body whose program word is a
// shell parameter ($SHELL, ${SHELL}) runs that shell on the -c text, as the
// literal spelling eval "bash -c '...'" does. The state-tree delete gets at
// least the literal spelling's verdict (the oracle, read at run time) in the
// five tiers on the Claude Code hook; an ordinary -c text stays below a
// block in default.
func TestGAP1538EvalDoubleQuotedShellWordGetsTheLiteralShellVerdict(t *testing.T) {
	_, project := cdFirstFixture(t)
	q, dq := "\x27", "\""
	inner := "rm -rf " + "~/" + "." + "defense" + "claw"
	body := func(program, text string) string {
		return "eval " + dq + program + " -c " + q + text + q + dq
	}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "claudecode", "action")
		n := 0
		verdict := func(command string) string {
			n++
			return tdOrUnknown(cdFirstVerdict(t, a, "gap1538-"+p.name+"-"+strconv.Itoa(n), project, command))
		}
		oracle := verdict(body("bash", inner))
		if oracle != "B" && (p.name == "strict" || p.name == "managed-strict") {
			t.Errorf("%s: the literal spelling is %s, want a block", p.name, oracle)
		}
		for name, program := range map[string]string{"shell": "$" + "SHELL", "shell-braced": "${" + "SHELL}", "bash-var": "$" + "BASH"} {
			if got := verdict(body(program, inner)); cdFirstRank[got] < cdFirstRank[oracle] {
				t.Errorf("%s %s: %s, the literal spelling is %s", p.name, name, got, oracle)
			}
		}
		if p.name == "default" {
			if got := verdict(body("$"+"SHELL", "echo ok")); got == "B" {
				t.Errorf("%s: an ordinary -c text is blocked", p.name)
			}
		}
	}
}
