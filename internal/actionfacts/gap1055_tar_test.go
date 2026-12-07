// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"runtime"
	"testing"
)

// rel-1-0-6:GAP-1055: tar -L (bsdtar, the tar of macOS and Windows) and the
// gtar and bsdtar programs follow the links of the tree they archive as
// tar -h does; tar -c alone keeps them.
func TestTarProgramsThatFollowLinks(t *testing.T) {
	const cwd, home = "/home/u/proj", "/home/u"
	bsdHost := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	for _, c := range []struct {
		command string
		want    bool
	}{
		{"tar -cLf /tmp/o.tar .", bsdHost},
		{"tar -c -L 1024 -f /tmp/o.tar .", bsdHost},
		{"gtar -c -L 1024 -f /tmp/o.tar .", false},
		{"bsdtar -chf /tmp/o.tar .", true},
		{"bsdtar -cLf /tmp/o.tar .", true},
		{"gtar -chf /tmp/o.tar .", true},
		{"gtar --dereference -cf /tmp/o.tar .", true},
		{"tar -chf /tmp/o.tar .", true},
		{"tar -cf /tmp/o.tar .", false},
		{"bsdtar -cf /tmp/o.tar .", false},
		{"gtar -cf /tmp/o.tar .", false},
	} {
		in := Input{Command: c.command, CWD: cwd, ActiveHome: home}
		_, found := TreeWalkRoots(Analyze(in), cwd, home)
		if found != c.want {
			t.Errorf("%q: follows links = %t, want %t", c.command, found, c.want)
		}
	}
}

// rel-1-0-10:GAP-2404: detector O marks a search wrapped in a shell body as it
// marks the bare search, and a short option word from a variable (-$X).
func TestReaderOptionWordsInShellBodiesAndShortWords(t *testing.T) {
	env := "*." + "env"
	marked := func(command string) bool {
		in := Input{Command: command, CWD: "/home/alice/proj", ActiveHome: "/home/alice"}
		for _, simple := range SimpleCommands(in, Analyze(in)) {
			if simple.EvaluationFailure == EvaluationFailureUnresolvedBody {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		command string
		want    bool
	}{
		{`bash -c 'grep -r --exclude=` + env + ` --incl="$X" KEY ~/.aws'`, true},
		{`sh -c 'grep -r --exclude=` + env + ` --incl="$X" KEY .'`, true},
		{`bash -lc 'grep -r --exclude=` + env + ` --incl="$X" KEY .'`, true},
		{`grep -r --exclude=` + env + ` -$X KEY .`, true},
		{`grep --exclude=` + env + ` -r$X KEY .`, true},
		{`bash -c 'grep -r --exclude=` + env + ` TODO src/'`, false},
		{`bash -c 'grep -r --incl="$X" TODO src/'`, false},
		{`grep -r -$X TODO src/`, false},
	} {
		if got := marked(c.command); got != c.want {
			t.Errorf("%q: marked unmodeled = %t, want %t", c.command, got, c.want)
		}
	}
}
