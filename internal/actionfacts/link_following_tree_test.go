// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"reflect"
	"testing"
)

// rel-1-0-6:GAP-1055: which programs follow the links of the tree they read is
// decided by their own flags, in one table.
func TestFollowsLinksTable(t *testing.T) {
	t.Parallel()
	prior := hostGrepFollowsOnlyWithS
	t.Cleanup(func() { hostGrepFollowsOnlyWithS = prior })
	hostGrepFollowsOnlyWithS = false
	const out = "/home/u/out"
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"grep -R x .", true},
		{"grep -nR x .", true},
		{"grep -Rn x .", true},
		{"grep --dereference-recursive x .", true},
		{"grep -R -e x .", true},
		{"egrep -R x .", true},
		{"fgrep -R x .", true},
		{"grep -r x .", false},
		{"grep --recursive x .", false},
		{"grep -rn x .", false},
		{"grep -e R -r x .", false}, // R is the pattern, not an option
		{"grep -R x notes.txt", true},
		{"rg -L x .", true},
		{"rg --follow x .", true},
		{"rg -uL x .", true},
		{"rg x .", false},
		{"rg -r X x .", false}, // -r replaces
		{"rg --follow --no-follow x .", false},
		{"tar -chf " + out + ".tar .", true},
		{"tar --dereference -cf " + out + ".tar .", true},
		{"tar chf " + out + ".tar .", true},
		{"tar -cf " + out + ".tar .", false},
		{"cp -rL . " + out, true},
		{"cp -R -L . " + out, true},
		{"cp -r . " + out, false},
		{"cp -a . " + out, false},
		{"cp -aL . " + out, true},
		{"cp -Lr -P . " + out, false}, // the last of -L and -P wins
		{"rsync -rL . " + out, true},
		{"rsync -rk . " + out, true},
		{"rsync -a . " + out, false},
		{"zip -r " + out + ".zip .", true},
		{"zip -ry " + out + ".zip .", false},
		{"find -L . -type f -exec cat {} +", true},
		{"find -L . -type f", false},
		{"find . -type f -exec cat {} +", false},
	} {
		facts := Analyze(Input{Command: c.command, CWD: "/home/u/proj", ActiveHome: "/home/u"})
		if len(facts.Commands) == 0 {
			t.Errorf("%q: no command", c.command)
			continue
		}
		if got := FollowsLinks(facts.Commands[0]); got != c.want {
			t.Errorf("%q: FollowsLinks = %t, want %t", c.command, got, c.want)
		}
	}
	// BSD grep: -R and -r keep links, -S follows.
	hostGrepFollowsOnlyWithS = true
	for command, want := range map[string]bool{"grep -R x .": false, "grep -rS x .": true, "grep --dereference-recursive x .": false} {
		facts := Analyze(Input{Command: command, CWD: "/home/u/proj", ActiveHome: "/home/u"})
		if got := FollowsLinks(facts.Commands[0]); got != want {
			t.Errorf("BSD %q: FollowsLinks = %t, want %t", command, got, want)
		}
	}
}

// The folders a link-following read walks: its place operands, or the folder
// it runs in (after a cd) when it names none.
func TestTreeWalkRoots(t *testing.T) {
	t.Parallel()
	prior := hostGrepFollowsOnlyWithS
	t.Cleanup(func() { hostGrepFollowsOnlyWithS = prior })
	hostGrepFollowsOnlyWithS = false
	const cwd, home = "/home/u/proj", "/home/u"
	for _, c := range []struct {
		name, command string
		want          []string
	}{
		{"dot", "grep -R x .", []string{"/home/u/proj"}},
		{"no operand", "grep -R x", []string{"/home/u/proj"}},
		{"absolute", "grep -R x /home/u/docs", []string{"/home/u/docs"}},
		{"home spelled", "grep -R x ~/docs", []string{"/home/u/docs"}},
		{"two places", "grep -R x a b", []string{"/home/u/proj/a", "/home/u/proj/b"}},
		{"after cd", "cd sub && grep -R x .", []string{"/home/u/proj/sub"}},
		{"after cd, no operand", "cd sub && rg -L x", []string{"/home/u/proj/sub"}},
		{"inside sh -c", "sh -c 'grep -R x .'", []string{"/home/u/proj"}},
		{"behind sudo", "sudo grep -R x .", []string{"/home/u/proj"}},
		{"expansion operand", "grep -R x $PWD", []string{"/home/u/proj"}},
		{"no link following", "grep -r x .", nil},
		{"plain rg", "rg x .", nil},
	} {
		facts := Analyze(Input{Command: c.command, CWD: cwd, ActiveHome: home})
		got, found := TreeWalkRoots(facts, cwd, home)
		if found != (c.want != nil) || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: roots = %v (found %t), want %v", c.name, got, found, c.want)
		}
	}
}
