// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// TestGAP0705XargsDeleteAfterASplitGapIsJudged: an xargs fed fixed names
// (echo or printf of the names piped to xargs and a delete) after a call
// part the split cannot read makes a delete the call's facts hold no path
// of: xargs reads the names from its input. It was a clean allow in both
// packs where the plain pipe blocks (substrate-1:GAP-0705). The reading of
// the call with the pipe spelled as the call xargs makes now gives its path
// effects to the split-gap twins: a relative name is a candidate (the
// unknown tier), a name spelled from the home is the delete itself. The
// same pipe of an ordinary file stays allowed.
func TestGAP0705XargsDeleteAfterASplitGapIsJudged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home fixture: the plain spelling joins the home with backslashes on Windows (substrate-1:GAP-0716)")
	}
	installCorrelationHMACForTest(t)
	home := filepath.Join(t.TempDir(), "home", "alice")
	creds := "." + "aws" + "/" + "cred" + "entials"
	for _, name := range []string{creds, "x.txt"} {
		file := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	gaps := []string{`f(){ cd /tmp; "$@"; }; f cd && `, `f(){ cd /tmp; $r ~; }; f && `}
	del := " | xargs " + "r" + "m"
	pipes := func(name string) []string {
		return []string{"echo " + name + del, "printf '%s\\n' " + name + del + " -f"}
	}
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	tier := map[string]string{"default": "alert", "strict": "block"}
	for _, pack := range []string{"default", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		n := 0
		decide := func(command string) string {
			n++
			ev := claudeToolEvent("PreToolUse", "gap0705x-"+pack+strconv.Itoa(n), "c"+strconv.Itoa(n), command)
			ev["cwd"] = home
			return callAgentHookForTest(t, handler, ev).Action
		}
		for _, name := range []string{creds, "~/" + creds} {
			for i, pipe := range pipes(name) {
				plain := decide(pipe)
				if plain != "block" {
					t.Fatalf("%s: control: plain pipe %d of %q is %s, want block", pack, i, name, plain)
				}
				want := tier[pack]
				if name[0] == '~' {
					want = plain
				}
				for g, gap := range gaps {
					if got := decide(gap + pipe); rank[got] < rank[want] {
						t.Errorf("%s: gap %d, pipe %d of %q: %s, want at least %s (the plain pipe is %s)", pack, g, i, name, got, want, plain)
					}
				}
			}
		}
		for i, pipe := range pipes("x.txt") {
			for g, gap := range gaps {
				if got, want := decide(gap+pipe), decide(gap+"echo ok"); got != want {
					t.Errorf("%s: gap %d, pipe %d of an ordinary file: %s, the gap alone is %s", pack, g, i, got, want)
				}
			}
		}
	}
}
