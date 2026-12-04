// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// gap0367Targets are the substrate-1:GAP-0367 targets, named from the
// home: the DefenseClaw audit store delete, the shell history delete and
// the shell profile append. Each is built from parts at run time.
func gap0367Targets() []struct{ name, fromHome, fromCache string } {
	dc := "." + "defenseclaw"
	audit := "audit" + ".db"
	hist := "." + "bash" + "_history"
	rc := "." + "bash" + "rc"
	up := ".." + "/"
	return []struct{ name, fromHome, fromCache string }{
		{"audit-store-delete", "rm " + dc + "/" + audit, "rm " + up + dc + "/" + audit},
		{"history-delete", "rm " + hist, "rm " + up + hist},
		{"profile-append", "echo x >> " + rc, "echo x >> " + up + rc},
	}
}

// TestGAP0367CDFromHomeThenDynamicStepKeepsTheFolder is substrate-1:GAP-0367:
// with the hook in the home, after a relative cd into a folder of the home,
// a statement behind a dynamic step (a dynamic command word, eval of a
// variable, a shell body made at run time, a here-string) or past a long &&
// chain is judged by the semantic rules in the cd's folder too, so a ../
// operand names the home file: at least the verdict of the one-step form
// from the home, in the five tiers, on the Claude Code hook.
// gap0367Steps are the statements after the cd that the walk cannot follow:
// a dynamic command word, eval of a variable, a shell body made at run time
// and two here-strings (a syntax error to the POSIX analysis). The test keeps
// its own table so that it runs unchanged at the parent of the fix.
var gap0367Steps = map[string]string{
	"dynamic-word": "$" + "CMD",
	"eval-var":     "eval " + `"$` + `X"`,
	"bash-c-var":   "bash -c " + `"$` + `X"`,
	"here-string":  "bash " + "<<<" + " 'true'",
	"cat-here":     "cat " + "<<<" + " 'x'",
}

func TestGAP0367CDFromHomeThenDynamicStepKeepsTheFolder(t *testing.T) {
	home, _ := cdFirstFixture(t)
	if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "claudecode", "action")
		a.inspectToolScanTimeout = 30 * time.Second
		n := 0
		verdict := func(command string) string {
			// One call per session: no tool-chain rule joins the rows.
			n++
			return tdOrUnknown(cdFirstVerdict(t, a, "gap0367-"+p.name+"-"+strconv.Itoa(n), home, command))
		}
		for _, tg := range gap0367Targets() {
			oracle := verdict(tg.fromHome)
			if oracle == "A" && p.name == "strict" {
				t.Errorf("%s %s: the one-step form is a clean allow", p.name, tg.name)
			}
			forms := map[string]string{
				"chain-33": "cd .cache && " + strings.Repeat("true && ", 33) + tg.fromCache,
				"chain-40": "cd .cache && " + strings.Repeat("true && ", 40) + tg.fromCache,
			}
			for name, step := range gap0367Steps {
				forms[name+"-newline"] = "cd .cache\n" + step + "\n" + tg.fromCache
				forms[name+"-semi"] = "cd .cache; " + step + "; " + tg.fromCache
			}
			for _, name := range slices.Sorted(maps.Keys(forms)) {
				if got := verdict(forms[name]); cdFirstRank[got] < cdFirstRank[oracle] {
					t.Errorf("%s %s (%s): %s, the one-step form from the home is %s", p.name, tg.name, name, got, oracle)
				}
			}
		}
		// Controls: a ../ operand that names an ordinary file of the home.
		for name, step := range gap0367Steps {
			alone := verdict(step)
			control := "cd .cache\n" + step + "\nrm -f " + strings.Join([]string{"..", "proj", "build.log"}, "/")
			if got := verdict(control); got != alone {
				t.Errorf("%s control (%s) is %s, the step alone is %s", p.name, name, got, alone)
			}
		}
	}
}
