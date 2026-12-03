// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

// rel-1-0-10:GAP-2404: detector O, the option words of a content search the
// reader does not model, in a call that spells a credentials-file pattern.
func TestReaderOptionWordsUnmodeled(t *testing.T) {
	env := "*." + "env"
	for _, c := range []struct {
		command string
		want    bool
	}{
		{`grep -r --exclude="` + env + `" --incl="$X" SECRET .`, true},
		{`grep -r --exclude="` + env + `" --inc=$X SECRET .`, true},
		{`grep -r --exclude="` + env + `" --include="$X" SECRET .`, true},
		{`grep -r --exclude="` + env + `" "$X" SECRET .`, true},
		{`grep -r --exclude="` + env + `" --incl "$X" SECRET .`, true},
		{`i=--include; grep -r --exclude=` + env + ` $i=` + env + ` KEY .`, true},
		{`grep -r --exclude="` + env + `" --$OPT=x KEY .`, true},
		{`/usr/bin/grep -R --exclude=` + env + ` --includ=x KEY .`, true},
		{`rg -g "$X" -g "!` + env + `" KEY .`, true},
		{`grep -r --include="` + env + `" KEY .`, false}, // whole and literal
		{`grep -r --incl="*.go" TODO .`, false},          // no credentials file
		{`grep -r "$X" src/`, false},
		{`grep -r --exclude="` + env + `" TODO src/`, false},
		{`grep -r -e$X KEY ` + env + ` .`, false},
		{`grep -r -A$N KEY ` + env + ` .`, false},
		{`grep -r -m$N KEY ` + env + ` .`, false},
		{`grep -r -f$F KEY ` + env + ` .`, false},
		{`grep -r -re$X KEY ` + env + ` .`, false},
		{`grep -r -r$X KEY ` + env + ` .`, true},
		{`rg -g$X KEY ` + env + ` .`, true},
		{`rg -e$X KEY ` + env + ` .`, false},
		{`grep --in=x KEY .` + env, false},                  // --in is ambiguous: grep refuses it
		{`grep -e "$X" --exclude="` + env + `" KEY`, false}, // not recursive, no file selection by variable
		{`echo --incl="$X" ` + env, false},
		{`grep -r --exclude="` + env + `" -- "$X" KEY .`, false}, // after --, an operand
	} {
		if got := readerOptionWordsUnmodeled(c.command); got != c.want {
			t.Errorf("%q: unmodeled = %t, want %t", c.command, got, c.want)
		}
	}
	in := Input{Command: `grep -r --exclude="` + env + `" --incl="$X" SECRET .`, CWD: "/home/alice/proj", ActiveHome: "/home/alice"}
	marked := false
	for _, simple := range SimpleCommands(in, Analyze(in)) {
		marked = marked || simple.EvaluationFailure == EvaluationFailureUnresolvedBody
	}
	if !marked {
		t.Errorf("the call is not read as an unresolved body")
	}
}
